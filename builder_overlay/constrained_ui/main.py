"""Frozen P4 Pico entry point: no writable config.json required."""
import src.constrained_text_screens as bridge
import mpy_launcher


def pico_config():
    return {
        "display": {"type": "oled_128x64", "i2c_address": "0x3C", "rotation": 180},
        "button_profile": "P4_PICO",
    }


# The runner reads its config during install_bridge(), before Controller starts.
bridge._mpy_config = pico_config
mpy_launcher.main()
