"""PyInstaller hook for LibCST: native parser extension, lazily imported submodules and data."""
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

hiddenimports = collect_submodules("libcst")
datas = collect_data_files("libcst")
binaries = collect_dynamic_libs("libcst")
