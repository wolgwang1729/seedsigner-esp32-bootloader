
# Appended to the P4 manifest after the standard frozen SeedSigner app.
require("ssd1306")
_ui = "$(MPY_DIR)/../../../constrained_ui"
package("src", base_path=_ui)
module("mpy_launcher.py", base_path=_ui)
module("main.py", base_path=_ui)
