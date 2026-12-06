# -*- mode: python ; coding: utf-8 -*-

import os

from PyInstaller.utils.hooks import collect_data_files

ROOT = os.path.abspath(os.path.join(SPECPATH, '..'))

# geoip2fast 是可选增强：未安装时 collect_data_files 只告警并返回空列表，
# 这里显式判断并给出提示，避免构建日志出现无意义的告警。
try:
    import geoip2fast  # noqa: F401
    GEOIP_DATAS = collect_data_files('geoip2fast')
except ImportError:
    print('[spec] geoip2fast 未安装，跳过其数据文件打包（运行时将自动回退到在线数据源）')
    GEOIP_DATAS = []

# psutil / geoip2fast 都在函数体内动态导入，显式声明避免静态分析漏掉。
HIDDEN_IMPORTS = ['psutil']
try:
    import geoip2fast  # noqa: F401
    HIDDEN_IMPORTS.append('geoip2fast')
except ImportError:
    pass

a = Analysis(
    [os.path.join(ROOT, 'ip_monitor.py')],
    pathex=[ROOT],
    binaries=[],
    datas=GEOIP_DATAS,
    hiddenimports=HIDDEN_IMPORTS,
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
    name='ipcli',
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
