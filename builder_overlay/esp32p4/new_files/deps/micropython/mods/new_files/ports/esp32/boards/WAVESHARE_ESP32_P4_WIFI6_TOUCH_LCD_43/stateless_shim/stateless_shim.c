#include "esp_attr.h"
/*
 * Stateless PSRAM Shim for SeedSigner Bootloader
 */

#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include "soc/timer_group_struct.h"
#include "soc/timer_periph.h"
#include "esp_rom_sys.h"
#include "esp_heap_caps.h"
#include "esp_heap_caps_init.h"
#include "hal/mmu_ll.h"
#include "hal/wdt_hal.h"
#include "esp_intr_alloc.h"
#include "soc/uart_periph.h"
#include "hal/uart_hal.h"
#include "hal/uart_ll.h"
#include "esp_cpu.h"

static void drain_uart_fifo(void) {
    for (volatile int i = 0; i < 5000000; i++);
}

__attribute__((used, section(".data"), aligned(16))) uint8_t custom_boot_stack[8192] = { 0 };

void IRAM_ATTR __attribute__((naked)) my_entry_point(void) {
    asm volatile (
        "li   t0, 0x6000          \n"
        "csrs mstatus, t0         \n"
        ".option push              \n"
        ".option norelax           \n"
        "la   gp, __global_pointer$ \n"
        ".option pop               \n"
        "la   sp, custom_boot_stack \n"
        "li   t0, 8192             \n"
        "add  sp, sp, t0           \n"
        "tail __wrap_call_start_cpu0 \n"
    );
}

extern void __real_call_start_cpu0(void);
extern int Cache_Invalidate_All(uint32_t map);

void IRAM_ATTR my_trap_handler(void) {
    uint32_t mcause, mepc;
    asm volatile ("csrr %0, mcause" : "=r"(mcause));
    asm volatile ("csrr %0, mepc" : "=r"(mepc));
    esp_rom_printf("\r\nTRAP! mcause=0x%08x mepc=0x%08x\r\n", mcause, mepc);
    drain_uart_fifo();
    while(1);
}

typedef struct {
    int (*fn)(void);
    uint16_t cores;
    uint16_t stage;
} esp_system_init_fn_t;

extern esp_system_init_fn_t _esp_system_init_fn_array_start;
extern esp_system_init_fn_t _esp_system_init_fn_array_end;

#include "hal/interrupt_clic_ll.h"
#include "soc/interrupts.h"

extern void esp_startup_start_app(void);
extern void esp_clk_init(void);
extern void esp_perip_clk_init(void);

static void core_intr_matrix_clear(void)
{
    for (int i = 0; i < ETS_MAX_INTR_SOURCE; i++) {
        interrupt_clic_ll_route(0, i, 0); // 0 is invalid/disabled for CLIC route usually
    }
}

#include <string.h>

extern int _bss_start_low, _bss_start_high;
extern int _bss_end_low, _bss_end_high;
extern int _rtc_bss_start, _rtc_bss_end;
extern int _iram_bss_start, _iram_bss_end;

void IRAM_ATTR __attribute__((noinline)) __wrap_call_start_cpu0(void) {
    esp_rom_printf("\r\n=== __wrap_call_start_cpu0 ENTERED ===\r\n");

    // Disable all hardware watchdogs (SWD, LP_WDT, MWDT0, MWDT1, RWDT) 
    // to prevent hardware resets during slow boot operations (like display init or hashing)
    wdt_hal_context_t rwdt_ctx = RWDT_HAL_CONTEXT_DEFAULT();
    wdt_hal_write_protect_disable(&rwdt_ctx);
    wdt_hal_disable(&rwdt_ctx);
    wdt_hal_write_protect_enable(&rwdt_ctx);

    #include "soc/soc.h"
    // Disable Super Watchdog (SWD)
    REG_WRITE(0x50116020, 0x50D83AA1);
    REG_WRITE(0x5011601C, (1U << 31) | (1U << 30) | (1U << 19) | (1U << 18));
    REG_WRITE(0x50116020, 0);

    // Disable Low Power Watchdog (LP_WDT)
    REG_WRITE(0x50116018, 0x50D83AA1);
    REG_WRITE(0x50116014, (1U << 31));
    REG_CLR_BIT(0x50116000, (1U << 31) | (0xFFFU << 19) | (1U << 12));
    REG_WRITE(0x5011602C, 0);
    REG_WRITE(0x50116030, 0xFFFFFFFF);
    REG_WRITE(0x50116018, 0);

    wdt_hal_context_t mwdt0_ctx = {.inst = WDT_MWDT0, .mwdt_dev = &TIMERG0};
    wdt_hal_write_protect_disable(&mwdt0_ctx);
    wdt_hal_disable(&mwdt0_ctx);
    wdt_hal_write_protect_enable(&mwdt0_ctx);

    wdt_hal_context_t mwdt1_ctx = {.inst = WDT_MWDT1, .mwdt_dev = &TIMERG1};
    wdt_hal_write_protect_disable(&mwdt1_ctx);
    wdt_hal_disable(&mwdt1_ctx);
    wdt_hal_write_protect_enable(&mwdt1_ctx);

    // Clear BSS!
    memset(&_bss_start_low, 0, ((uint8_t *)&_bss_end_low - (uint8_t *)&_bss_start_low));
    memset(&_bss_start_high, 0, ((uint8_t *)&_bss_end_high - (uint8_t *)&_bss_start_high));
    memset(&_rtc_bss_start, 0, ((uint8_t *)&_rtc_bss_end - (uint8_t *)&_rtc_bss_start));
    memset(&_iram_bss_start, 0, ((uint8_t *)&_iram_bss_end - (uint8_t *)&_iram_bss_start));

    esp_rom_printf("BSS cleared.\r\n");

    /* Install diagnostic trap handler */
    asm volatile ("csrw mtvec, %0" : : "r"(my_trap_handler));

    Cache_Invalidate_All(0x03);
    asm volatile ("fence.i\n");

    esp_rom_printf("Calling clocks init...\r\n");
    esp_clk_init();
    esp_perip_clk_init();
    core_intr_matrix_clear();
    esp_rom_printf("Clocks initialized.\r\n");

    esp_rom_printf("Initializing MMU software contexts...\r\n");
    extern void esp_mmu_map_init(void);
    esp_mmu_map_init();

    esp_rom_printf("Calling init functions...\r\n");
    esp_system_init_fn_t *p = &_esp_system_init_fn_array_start;
    
    // First pass: Stage 0
    while (p < &_esp_system_init_fn_array_end) {
        if ((p->cores & 1) && (p->stage == 0)) {
            esp_rom_printf("--- calling fn %p, stage 0 ---\r\n", p->fn);
            drain_uart_fifo();
            if (p->fn()) {
                esp_rom_printf("init failed\n");
                while(1);
            }
        }
        p++;
    }

    // Run global constructors
    esp_rom_printf("Running global constructors...\r\n");
    extern void (*__init_priority_array_start)(void);
    extern void (*__init_priority_array_end)(void);
    extern void (*__init_array_start)(void);
    extern void (*__init_array_end)(void);
    void (**ctor)(void);
    for (ctor = &__init_priority_array_start; ctor < &__init_priority_array_end; ++ctor) {
        (*ctor)();
    }
    for (ctor = &__init_array_end - 1; ctor >= &__init_array_start; --ctor) {
        (*ctor)();
    }

    // Second pass: Stage 1
    p = &_esp_system_init_fn_array_start;
    while (p < &_esp_system_init_fn_array_end) {
        if ((p->cores & 1) && (p->stage == 1)) {
            esp_rom_printf("--- calling fn %p, stage 1 ---\r\n", p->fn);
            drain_uart_fifo();
            if (p->fn()) {
                esp_rom_printf("init failed\n");
                while(1);
            }
        }
        p++;
    }

    // The loader remaps low virtual pages onto the staged image. Their
    // physical backing can extend past 8 MiB, so exclude its aliases too.
    // Only use the contiguous identity-mapped tail of the P4's 32 MiB.
    const uint32_t page_count = (32u << 20) / SOC_MMU_PAGE_SIZE;
    uint32_t first = (8u << 20) / SOC_MMU_PAGE_SIZE;
    for (uint32_t i = 0; i < page_count; ++i) {
        uint32_t entry = mmu_ll_read_entry(MMU_LL_PSRAM_MMU_ID, i);
        uint32_t phys = entry & SOC_MMU_PSRAM_VALID_VAL_MASK;
        if (!(entry & SOC_MMU_PSRAM_VALID)) {
            if (i >= first) first = i + 1;
        } else if (phys != i) {
            if (i >= first) first = i + 1;
            if (phys >= first) first = phys + 1;
        }
    }
    const uint32_t start = SOC_MMU_PSRAM_VADDR_BASE + first * SOC_MMU_PAGE_SIZE;
    const uint32_t end = SOC_MMU_PSRAM_VADDR_BASE + page_count * SOC_MMU_PAGE_SIZE;
    const uint32_t caps[] = {MALLOC_CAP_SPIRAM | MALLOC_CAP_DEFAULT, 0,
                             MALLOC_CAP_8BIT | MALLOC_CAP_32BIT | MALLOC_CAP_SIMD};
    if (start >= end || heap_caps_add_region_with_caps(caps, start, end) != ESP_OK) {
        esp_rom_printf("Cannot register PSRAM heap at 0x%x\r\n", (unsigned)start);
        while (1);
    }
    // Normal IDF startup enables external malloc after PSRAM initialization.
    // The shim inherits PSRAM from the loader and skips that initialization.
    // MicroPython uses malloc for both the initial GC heap and split heaps.
    heap_caps_malloc_extmem_enable(CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL);
    esp_rom_printf("PSRAM heap 0x%x..0x%x, external malloc enabled\r\n",
                   (unsigned)start, (unsigned)end);

    /* Install the app's CLIC vector tables.
     *
     * A normal IDF app gets these from call_start_cpu0() -> init_cpu(); the shim
     * replaces call_start_cpu0(), so we do it here. The FreeRTOS tick and every
     * other interrupt vectors through xtvt/mtvt into the app's _mtvt_table. If the
     * tables are not installed the app's tick hooks never fire properly and the
     * interrupt watchdog (MWDT, re-armed by esp_int_wdt_init in
     * esp_startup_start_app) is never fed -> HP_SYS_HP_WDT_RESET.
     */
    extern char _vector_table[];
    extern char _mtvt_table[];
    esp_cpu_intr_set_ivt_addr(_vector_table);
    esp_cpu_intr_set_mtvt_addr(_mtvt_table);

    esp_rom_printf("Jumping to esp_startup_start_app...\r\n");
    drain_uart_fifo();
    esp_startup_start_app();

    while(1);
}

void IRAM_ATTR __wrap_cache_hal_init(void) { esp_rom_printf("[Intercepted] cache_hal_init\r\n"); drain_uart_fifo(); }
void IRAM_ATTR __wrap_mspi_timing_flash_tuning(void) { esp_rom_printf("[Intercepted] mspi_timing_flash_tuning\r\n"); drain_uart_fifo(); }
int IRAM_ATTR __wrap_esp_psram_chip_init(void) { esp_rom_printf("[Intercepted] esp_psram_chip_init\r\n"); drain_uart_fifo(); return 0; }
void IRAM_ATTR __wrap_bootloader_flash_update_id(void) { esp_rom_printf("[Intercepted] bootloader_flash_update_id\r\n"); drain_uart_fifo(); }
int IRAM_ATTR __wrap_image_process(void) { esp_rom_printf("[Intercepted] image_process\r\n"); drain_uart_fifo(); return 0; }
extern esp_err_t __real_spi_flash_init_chip_state(void);
extern void __real_esp_mspi_pin_init(void);
extern void __real_esp_mspi_pin_reserve(void);

esp_err_t IRAM_ATTR __wrap_spi_flash_init_chip_state(void) {
    esp_rom_printf("[Intercepted] spi_flash_init_chip_state -> calling real\r\n"); drain_uart_fifo();
    return __real_spi_flash_init_chip_state();
}
void IRAM_ATTR __wrap_esp_mspi_pin_init(void) {
    esp_rom_printf("[Intercepted] esp_mspi_pin_init -> calling real\r\n"); drain_uart_fifo();
    __real_esp_mspi_pin_init();
}
void IRAM_ATTR __wrap_esp_mspi_pin_reserve(void) {
    esp_rom_printf("[Intercepted] esp_mspi_pin_reserve -> calling real\r\n"); drain_uart_fifo();
    __real_esp_mspi_pin_reserve();
}
void IRAM_ATTR __wrap_esp_rom_output_tx_wait_idle(uint8_t uart_no) { }
void IRAM_ATTR __wrap_esp_rom_uart_set_clock_baudrate(uint8_t uart_no, uint32_t clock_hz, uint32_t baud_rate) { }

extern void uart_irq_handler(void *arg);

void IRAM_ATTR __wrap_uart_stdout_init(void) {
    // MicroPython's stock uart_stdout_init() installs the UART0 RX interrupt so REPL
    // keystrokes reach stdin_ringbuf. The stateless loader has already configured
    // UART0 (pin mux, 115200 baud) and the ROM console driver owns the peripheral, so
    // we deliberately do NOT reset the UART here (that would call uart_hal_init()).
    // Only wire up the RX interrupt path, preserving the bootloader's UART config.
    uart_hal_context_t repl_hal = { .dev = UART_LL_GET_HW(0) };
    esp_err_t err = esp_intr_alloc(uart_periph_signal[0].irq,
        ESP_INTR_FLAG_LOWMED | ESP_INTR_FLAG_IRAM,
        uart_irq_handler, NULL, NULL);
    if (err != ESP_OK) {
        esp_rom_printf("[P11] uart_stdout_init: esp_intr_alloc failed %d\r\n", err);
        return;
    }
    uart_hal_set_rxfifo_full_thr(&repl_hal, SOC_UART_FIFO_LEN - 8);
    uart_hal_set_rx_timeout(&repl_hal, 10);
    uart_hal_ena_intr_mask(&repl_hal, UART_INTR_RXFIFO_FULL | UART_INTR_RXFIFO_TOUT);
}
void IRAM_ATTR __wrap_esp_rtc_init(void) { esp_rom_printf("[Intercepted] esp_rtc_init\r\n"); drain_uart_fifo(); }

extern void *__real_heap_caps_calloc(size_t n, size_t size, uint32_t caps);

void * IRAM_ATTR __wrap_heap_caps_calloc(size_t n, size_t size, uint32_t caps) {
    if ((caps & (1 << 10)) && (caps & (1 << 3))) { 
        caps &= ~(1 << 3);
    }
    return __real_heap_caps_calloc(n, size, caps);
}
