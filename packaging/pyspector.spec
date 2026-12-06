# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: one-file ``pyspector`` CLI.

Build with ``python scripts/release/build_binary.py`` (which sets PYSPECTOR_BUILD_VERSION and
PYSPECTOR_BUILD_INFO) or directly: ``pyinstaller packaging/pyspector.spec``.
Requires ``pyspector`` (with the Rust extension) to be installed in the build environment.
"""
import os

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

SPEC_DIR = os.path.abspath(SPECPATH)  # noqa: F821 - provided by PyInstaller
ENTRY = os.path.join(SPEC_DIR, "pyspector_cli_entry.py")
BUILD_INFO = os.environ.get("PYSPECTOR_BUILD_INFO", "")

datas = []
if BUILD_INFO and os.path.isfile(BUILD_INFO):
    datas.append((BUILD_INFO, "."))  # becomes <bundle>/_build_info.json
try:
    datas += copy_metadata("pyspector")
except Exception:  # not pip-installed (e.g. plain .pth development install)
    pass
for dist in ("click", "textual", "jsonschema", "jsonschema_specifications", "referencing"):
    try:
        datas += copy_metadata(dist)
    except Exception:
        pass
for pkg in ("jsonschema", "jsonschema_specifications", "rfc3987_syntax", "certifi", "sarif_om"):
    try:  # rfc3987_syntax (a jsonschema format dependency) ships a lark grammar file
        datas += collect_data_files(pkg)
    except Exception:
        pass

hiddenimports = [
    "pyspector._rust_core",
    "click", "rich", "toml", "requests", "jinja2", "watchdog", "watchdog.observers",
    "libcst", "textual", "jsonschema", "jsonschema_specifications", "referencing",
    "sarif_om", "yaml",
] + collect_submodules("sarif_om") + collect_submodules("jsonschema")

a = Analysis(
    [ENTRY],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[os.path.join(SPEC_DIR, "hooks")],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "pytest", "IPython", "setuptools.tests"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="pyspector",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    runtime_tmpdir=None,
)
