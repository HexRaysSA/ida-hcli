# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules, copy_metadata
from PyInstaller.depend.bindepend import get_python_library_path
from packaging.requirements import Requirement
import importlib.metadata
import os
import sys

artifact_name = os.environ.get("ARTIFACT_NAME", "hcli")

datas = []
datas += copy_metadata('ida-hcli')

hiddenimports = collect_submodules('rich._unicode_data')
# ida-packs pushes Lumina packs. On every platform its dependency marker (pyproject.toml) allows, the
# binary must bundle it: a missing or unloadable ida-packs fails the build here, not a user's push.
# Its native extension is found through the import; the version it reports comes from its metadata.
requirement = next(r for r in map(Requirement, importlib.metadata.requires('ida-hcli')) if r.name == 'ida-packs')
if requirement.marker is None or requirement.marker.evaluate():
    import ida_packs.lumina  # noqa: F401

    datas += copy_metadata('ida-packs')
    hiddenimports += collect_submodules('ida_packs')

binaries = []
if sys.platform == "win32":
    python3_dll = os.path.join(os.path.dirname(get_python_library_path()), "python3.dll")
    assert os.path.exists(python3_dll), f"python3.dll not found next to the interpreter: {python3_dll}"
    binaries.append((python3_dll, "."))


a = Analysis(
    ['src/hcli/main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=artifact_name,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
