"""Run the frozen entry point with the real runner and simulated P4 hardware."""
import os
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


class PicoStartup(unittest.TestCase):
    def test_oled_and_switches(self):
        machine = Mock()
        machine.Pin.side_effect = lambda number, *args: number
        oled = Mock()
        controller = Mock()
        modules = {
            "machine": machine,
            "ssd1306": SimpleNamespace(SSD1306_I2C=oled),
            "seedsigner": SimpleNamespace(),
            "seedsigner.controller": SimpleNamespace(Controller=controller),
        }
        runner = ROOT / "seedsigner-constrained-ui-runner"
        with patch.dict(sys.modules, modules), \
                patch.object(sys, "path", [str(runner), *sys.path]), \
                patch.object(os, "uname", return_value=SimpleNamespace(machine="Pico with ESP32P4")):
            runpy.run_path(str(ROOT / "builder_overlay/constrained_ui/main.py"))
            bridge = sys.modules["seedsigner_lvgl_screens"]
            machine.I2C.assert_called_once_with(0, sda=7, scl=8, freq=100000)
            oled.assert_called_once_with(128, 64, machine.I2C.return_value, addr=0x3C)
            oled.return_value.rotate.assert_called_once_with(0)
            self.assertIsNone(bridge._hardware_input._serial)
            self.assertEqual(dict(bridge._hardware_input.pins), {
                "KEY1": 16, "LEFT": 6, "ENTER": 15, "RIGHT": 14, "UP": 4, "DOWN": 5,
            })
            controller.get_instance.return_value.start.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
