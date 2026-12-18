# 内置便携 STM32 OpenOCD 目录说明

为避免将第三方二进制文件提交进 Git 源码仓库，本目录仅保留说明文档。
构建自带 OpenOCD 的免安装 `.exe`（裸机无 OpenOCD 即可运行 STM32 硬件探针与 Tab 6 芯片救砖）时：

1. 下载标准 **xPack OpenOCD**（GNU GPL v2，推荐 0.12.0+）。
2. 将以下文件放入本目录：
   - `bundled/openocd/bin/`：`openocd.exe`、`libusb-1.0.dll`、`libftdi1.dll`
   - `bundled/openocd/scripts/`：`*.tcl`、`file_renaming.cfg`、`interface/`、`target/stm32*`、`target/swj-dp.tcl`
   - `bundled/openocd/licenses/`：OpenOCD GPL v2 许可证文件
3. 执行根目录 `build_exe.bat`，`mcu_flash_doctor.spec` 会自动识别并打包进 `dist\MCU_Flash_Doctor.exe`。

> **反虚假检测说明**：内置 OpenOCD 被标记为 `is_bundled=True`，**仅用于本工具的只读硬件探针与救砖兜底**，不会在诊断 CMake 工程时掩盖“本机未安装 OpenOCD”的真实缺口。
