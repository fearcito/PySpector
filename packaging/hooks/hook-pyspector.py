"""PyInstaller hook for the ``pyspector`` package.

Collects everything the standalone binary needs at run time:
* all submodules, including the Rust extension ``pyspector._rust_core``;
* packaged data (rule TOML files, JSON schemas, the recipe corpus);
* the ``verify/instrument`` and ``verify/oracle`` *source files*, which are read as text and copied
  into sandboxes (a frozen PYZ alone would not provide them).
"""
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hiddenimports = collect_submodules("pyspector") + ["pyspector._rust_core"]

datas = collect_data_files(
    "pyspector",
    includes=[
        "rules/*.toml",
        "schemas/*.json",
        "corpus/**/*",
    ],
)
datas += collect_data_files(
    "pyspector",
    include_py_files=True,
    includes=["verify/instrument/*.py", "verify/oracle/*.py"],
)
