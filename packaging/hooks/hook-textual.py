"""PyInstaller hook for Textual (the triage TUI): CSS/data files and dynamically imported widgets."""
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hiddenimports = collect_submodules("textual") + collect_submodules("rich._unicode_data")
datas = collect_data_files("textual")
