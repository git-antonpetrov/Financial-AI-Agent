# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path


a = Analysis(
    ['main.py'],
    pathex=[str(Path(SPECPATH).resolve().parents[3])],
    binaries=[],
    datas=[('dist/processor.json', '.')],
    hiddenimports=['src.admin.client.backend.document_artifact', 'src.admin.document_processing.contracts.primitives'],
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

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='admin-backend',
    icon='../native/icon.ico',
    version='windows-version.txt',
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
