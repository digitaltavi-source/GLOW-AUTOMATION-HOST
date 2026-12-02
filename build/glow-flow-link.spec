# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller onefile spec for GLOW Flow Link v0.1.0 (`glow-flow-link-0.1.0.exe`).

Honest build law (GLOW-EIG-001):
- Must be executed natively on Windows 10/11 (`build\\build_windows.bat`).
- NEVER bundles `config.local.json`, `data/`, `license_server/`, or user credentials.
- Bundles single-source `glow_flow_core/` from either `<ROOT>/glow_flow_core`
  (extracted Windows source bundle) or sibling `../glow-auto-v1/app`.
"""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(SPEC)))
BUNDLED_CORE_PARENT = ROOT
SIBLING_CORE_PARENT = os.path.abspath(os.path.join(ROOT, "..", "glow-auto-v1", "app"))

if os.path.isfile(os.path.join(BUNDLED_CORE_PARENT, "glow_flow_core", "__init__.py")):
    CORE_PARENT = BUNDLED_CORE_PARENT
else:
    CORE_PARENT = SIBLING_CORE_PARENT

block_cipher = None

FLOW_LINK_MODULES = [
    "flow_link",
    "flow_link.__main__",
    "flow_link.config",
    "flow_link.core_bridge",
    "flow_link.license_client",
    "flow_link.server",
    "flow_link.store",
    "glow_flow_core",
    "glow_flow_core.config_core",
    "glow_flow_core.errors",
    "glow_flow_core.flow_runner",
]

a = Analysis(
    [os.path.join(ROOT, "flow_link", "server.py")],
    pathex=[ROOT, CORE_PARENT],
    binaries=[],
    datas=[
        (os.path.join(ROOT, "web", "index.html"), "web"),
        (os.path.join(ROOT, "flow_link", "config.example.json"), "flow_link"),
        (os.path.join(ROOT, "README.md"), "."),
    ],
    hiddenimports=FLOW_LINK_MODULES + [
        "http.server",
        "json",
        "urllib.request",
        "playwright.sync_api",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "license_server",
        "tests",
        "tkinter",
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="glow-flow-link-0.1.0",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
)
