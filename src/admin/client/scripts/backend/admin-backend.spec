# -*- mode: python ; coding: utf-8 -*-

import argparse
import sys
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('--with-processor', action='store_true')
parser.add_argument('--processor-manifest', type=Path, default=None)
options = parser.parse_args()

packaging_dir = Path(SPECPATH).resolve()
client_dir = packaging_dir.parents[1]
backend_dir = client_dir / 'backend'
processor_manifest = (
    options.processor_manifest.resolve()
    if options.processor_manifest is not None
    else (backend_dir / 'dist/processor.json')
)

a = Analysis(
    [str(backend_dir / 'main.py')],
    pathex=[str(client_dir.parents[2])],
    binaries=[],
    datas=[(str(processor_manifest), '.')] if options.with_processor else [],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'pdb',
        'unittest',
        'pydoc',
        'doctest',
        'tkinter',
        'idlelib',
        'test',
    ],
    noarchive=False,
    optimize=2,
)
pyz = PYZ(a.pure)

windows = sys.platform == "win32"
exe = EXE(
    pyz,
    a.scripts,
    a.binaries if windows else [],
    a.datas if windows else [],
    [],
    exclude_binaries=not windows,
    name='admin-backend',
    icon=str(client_dir / 'frontend/desktop/Resources/Icons/icon.ico') if windows else None,
    version=str(packaging_dir / 'windows-version.txt') if windows else None,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=True,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

if not windows:
    bundle = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='backend')
