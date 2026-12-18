# -*- mode: python ; coding: utf-8 -*-
"""MCU Flash Doctor PyInstaller 打包配置（单文件无黑框 Windows .exe）。"""

from pathlib import Path

block_cipher = None
project_root = Path(SPECPATH)

extra_datas = [
    (str(project_root / "rules" / "flash_rules.yaml"), "rules"),
]
# 若存在裁剪内置 STM32 OpenOCD，整包内置进 .exe（零配置裸机即可跑硬件探针与救砖）
bundled_ocd_root = project_root / "bundled" / "openocd"
if (bundled_ocd_root / "bin" / "openocd.exe").is_file():
    extra_datas.append((str(bundled_ocd_root), "bundled/openocd"))

a = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=extra_datas,
    hiddenimports=[
        "lxml._elementpath",
        "lxml.etree",
        "serial",
        "serial.tools",
        "serial.tools.list_ports",
        "serial.tools.list_ports_windows",
        "yaml",
        "elftools.elf.elffile",
        "psutil",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # 剔除与本工具无关的大型第三方库与 Qt 非必要组件，减小 exe 体积
        "tkinter",
        "matplotlib",
        "numpy",
        "scipy",
        "pandas",
        "cv2",
        "PIL",
        "IPython",
        "jupyter",
        "pytest",
        "frida",
        "unicorn",
        "capstone",
        "lief",
        "androguard",
        "fitz",
        "pypdf",
        "reportlab",
        "sqlalchemy",
        "cryptography",
        "pydantic",
        "PySide6.QtWebEngineCore",
        "PySide6.QtWebEngineWidgets",
        "PySide6.QtWebChannel",
        "PySide6.Qt3DCore",
        "PySide6.Qt3DRender",
        "PySide6.Qt3DInput",
        "PySide6.Qt3DLogic",
        "PySide6.Qt3DExtras",
        "PySide6.QtMultimedia",
        "PySide6.QtMultimediaWidgets",
        "PySide6.QtQuick",
        "PySide6.QtQuickWidgets",
        "PySide6.QtQml",
        "PySide6.QtCharts",
        "PySide6.QtDataVisualization",
        "PySide6.QtBluetooth",
        "PySide6.QtLocation",
        "PySide6.QtPositioning",
        "PySide6.QtSensors",
        "PySide6.QtSql",
        "PySide6.QtDesigner",
        "PySide6.QtHelp",
        "PySide6.QtTest",
        "PySide6.QtPdf",
        "PySide6.QtPdfWidgets",
        "PySide6.QtNetwork",
        "PySide6.QtOpenGL",
        "PySide6.QtOpenGLWidgets",
        "PySide6.QtPrintSupport",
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
    name="MCU_Flash_Doctor",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
