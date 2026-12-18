@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === 正在打包 MCU_Flash_Doctor.exe ===
python -m PyInstaller --clean --noconfirm mcu_flash_doctor.spec
if errorlevel 1 (
    echo [失败] PyInstaller 打包出错！
    pause
    exit /b 1
)
echo.
echo [完成] 生成路径: "%~dp0dist\MCU_Flash_Doctor.exe"
pause
