@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
title MCU Flash Doctor 启动器

cd /d "%~dp0"

REM 1. 查找可用的 Python 解释器（优先 PATH 中的 python，排除 Microsoft Store 空壳）
set "PY_EXE="
for /f "delims=" %%I in ('where python 2^>nul') do (
    echo "%%I" | findstr /I "WindowsApps" >nul
    if errorlevel 1 (
        if not defined PY_EXE set "PY_EXE=%%I"
    )
)

if not defined PY_EXE (
    where py >nul 2>&1
    if not errorlevel 1 (
        for /f "delims=" %%I in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do (
            if not defined PY_EXE set "PY_EXE=%%I"
        )
    )
)

if not defined PY_EXE (
    echo [错误] 未检测到可用的 Python 3 环境。
    echo 请先安装 Python 3.10+ 并勾选 Add Python to PATH，或从 Conda 环境运行。
    pause
    exit /b 1
)

REM 2. 校验全部核心依赖包，缺失时自动安装（避免 pythonw 无声闪退）
"%PY_EXE%" -c "import PySide6, yaml, psutil, elftools, lxml, serial" >nul 2>&1
if errorlevel 1 (
    echo [提示] 检测到当前 Python 环境缺少依赖包，正在尝试自动安装 requirements.txt ...
    echo 使用解释器: "%PY_EXE%"
    "%PY_EXE%" -m pip install -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo.
        echo [错误] 依赖安装失败，请手动执行：
        echo   "%PY_EXE%" -m pip install -r "%~dp0requirements.txt"
        pause
        exit /b 1
    )
)

REM 3. 查找同目录 pythonw.exe 以无黑框方式启动 GUI（找不到则退回 python.exe）
for %%F in ("%PY_EXE%") do set "PYW_EXE=%%~dpFpythonw.exe"
if exist "%PYW_EXE%" (
    set "LAUNCH_EXE=%PYW_EXE%"
) else (
    set "LAUNCH_EXE=%PY_EXE%"
)

REM 4. 支持直接将工程文件夹拖拽到本 bat 图标上打开（处理盘符根目录末尾反斜杠避免引号转义冲突）
if "%~1"=="" (
    start "" "%LAUNCH_EXE%" "%~dp0main.py"
) else (
    set "TARGET_ARG=%~1"
    if "!TARGET_ARG:~-1!"=="\" set "TARGET_ARG=!TARGET_ARG:~0,-1!"
    start "" "%LAUNCH_EXE%" "%~dp0main.py" --project "!TARGET_ARG!"
)

endlocal
exit /b 0
