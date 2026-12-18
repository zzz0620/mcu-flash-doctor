# MCU Flash Doctor

面向嵌入式与机器人电控战队的 **STM32 / 先楫 HPM6750 烧录故障多维诊断与芯片救砖桌面工具**（Windows，Python + PySide6）。

针对多人协作中高频出现的 Keil MDK 环境缺失、CMake + OpenOCD 路径/脚本错配、多版本 OpenOCD 抢占 PATH、USB 驱动互踩、固件架构/地址错误、CubeMX 未开 SWD 自锁以及芯片读保护等问题，通过「静态配置审计 + 本机环境/USB 实测 + 只读硬件探针 + 报错日志交叉印证」快速给出明确判定（**可以烧录 / 不能烧录 / 存在风险 / 物理边界待排查**）与可执行修复步骤。

---

## 一、支持平台与调试器矩阵

| 类别 | 支持范围 |
| :--- | :--- |
| **目标芯片** | **STM32**：F1（如 F103）、F4（如 F407/F427）、G4（如 G431）、H7（如 H723/H743）<br>**先楫 RISC-V**：HPM6750（支持单核/双核配置与片外 XPI NOR Flash 识别） |
| **工程与构建体系** | Keil MDK（`.uvprojx` / `.uvoptx`）、STM32CubeMX（`.ioc`）、CMake + OpenOCD（`CMakeLists.txt` / `CMakePresets.json` / `*.cfg` / `*.ld` / `.vscode/tasks.json & launch.json`）、HPM SDK 工程 |
| **USB 调试器** | ST-Link（V1 / V2 / V2-1 / V3）、DAP-Link / CMSIS-DAP（v1 HID & v2 WinUSB）、FT2232 / FT4232 / FT232H（先楫 JTAG 常用）、J-Link、WCH-Link |

---

## 二、核心检测能力

### 1. 反虚假检测设计原则
- **五态严格输出**：每项检测严格标记 `FAIL`（已实证失败）、`WARN`（风险预警）、`UNKNOWN`（证据不足或处于物理硬件边界）、`PASS`（已实证通过）、`SKIPPED`（不适用当前平台或未启用），不把未测或物理不可判项伪装为通过。
- **置信度分层**：每条结论标明 `已实证`、`日志推断` 或 `物理边界`，并附完整证据链（文件路径、USB 实例 ID 与驱动服务名、占用进程 PID、ELF 段信息或探针原文）。
- **总判定大横幅与真实进度条**：点击检测后按 7 个阶段推进真实进度条，结束后无论结果如何都在顶部明确显示总判定（如「可以烧录」「不能烧录」「暂不能烧录（未插调试器）」「预计可以烧录（存在风险预警）」「无法确认能否烧录」），并注明已实证范围。
- **默认只读安全**：常规诊断与硬件探针全只读，不修改系统注册表；高危写操作（救砖/硬写入）独立隔离在 Tab 6 且必须经命令预览与二次弹窗确认。

### 2. 六大诊断维度
1. **宿主与路径**：工程目录非 ASCII 中文、空格、路径超长；Windows 中文用户名对 Keil Pack 路径的潜在影响。
2. **USB 调试器与驱动（Windows SetupAPI 原生只读枚举）**：识别在位设备 `VID:PID`、设备管理器状态码（Code 10/28/43）、复合设备调试子接口真实驱动（`STTub30` / `WinUSB` / `HidUsb` / `FTDIBUS`）、关联虚拟串口；拦截 HPM6750 误插 ST-Link、FT2232 未绑 `WinUSB`、ST-Link V2 纯 `WinUSB` 与 Keil 冲突。
3. **进程与调试端口占用**：扫描残留 `openocd`、`UV4`、`STM32_Programmer_CLI`、`ST-LINK_gdbserver`、`JLinkGDBServer`、`pyocd`、`gdb` 与 TCP 端口 `3333 / 4444 / 6666 / 2331 / 61234`。
4. **工具链与 OpenOCD 变体鉴别**：全盘+PATH 发现本机全部 OpenOCD 并实测其是否支持 STM32（`target/stm32*.cfg`）和先楫 HPM（`hpm_sdk/boards/openocd`），拦截 PATH 优先级互踩；扫描 Keil MDK（兼容 `MDK` 子目录、自定义 AC5 文件夹名、`RTEPATH` 实装 DFP Pack，自动跳过 `LIC` 密钥）；检查 `arm-none-eabi-gcc`、`riscv32-unknown-elf-gcc`、`cmake`、`ninja`、`HPM_SDK_BASE`。
5. **工程静态配置与 ELF/HEX 镜像实测**：
   - Keil：是否误勾 `Use Simulator`、调试器选型与实插硬件冲突、`Port=JTAG` 警告、Flash 算法缺失或跨系列错配、H7 算法 RAM 地址、AC5/AC6 与本机 Keil 核对。
   - CubeMX：`.ioc` 忘记开启 `SYS -> Debug -> Serial Wire`、H7 供电配置（LDO/SMPS）复核。
   - CMake/OpenOCD：队友硬编码绝对路径、`interface/target` 错配、HPM 误配 `swd`、`.bin` 漏写基址、`srst_only` 缺 NRST 线预警、过高速率提醒。
   - 二进制产物（`pyelftools` + Intel HEX 校验和检查）：校验文件存在性与完整性、CPU 架构（`EM_ARM` vs `EM_RISCV`）、写入段物理地址范围（含 STM32 CCMRAM/ITCM/DTCM/AXI/SRAM/QSPI 与 HPM XPI/ILM/DLM/AXI/SDRAM）、对比最新源码时间戳识别陈旧固件。
6. **只读硬件探针（需手动点击「含硬件探针诊断 (只读)」）**：
   - STM32：低速 `400 kHz` SWD 两阶段探测（先 `Normal`，失败自动切 `Under Reset` 复测，100% 鉴别“固件软锁死 SWD”与“物理断连”）；读取 `Vtarget`（支持 VREF 采样的调试器）、`DPIDR`、`DBGMCU_IDCODE`（比对芯片真实型号）、Option Bytes 读保护 `RDP Level 0 / 1 / 2`。
   - HPM6750：低速 `1 MHz` JTAG 探测 RISC-V TAP `IDCODE` 并区分 USB 驱动失败与 JTAG 链全 1/全 0 断连。

---

## 三、获取与运行方式

### 方式 1：直接运行独立免安装 `.exe`（推荐发给战队成员）
1. 在本仓库 **Releases** 页面下载最新版 `MCU_Flash_Doctor.exe`（或使用 `build_exe.bat` 本地构建）。
2. 双击 `MCU_Flash_Doctor.exe` 直接打开桌面窗口，无需安装 Python 环境。
3. **开箱即用内置 STM32 OpenOCD（v1.1.0+）**：Release 发布的 `.exe` 已内置精简版标准 STM32 xPack OpenOCD 0.12.0（GNU GPL v2，含 `openocd.exe`、`libusb-1.0.dll`、`libftdi1.dll` 及 STM32F1/F4/G4/H7 脚本）。即使电脑只装了 Keil（完全未装 OpenOCD 或 CubeProgrammer），插入 ST-Link / DAP-Link 也可直接运行「含硬件探针诊断」和「Tab 6 芯片救砖 / 硬刷 Flash」。
   > 反虚假检测保证：内置 OpenOCD 仅作探针/救砖兜底，诊断 CMake 工程时仍会如实指出本机环境是否安装 OpenOCD，绝不掩盖本机环境缺口。
4. 首次启动会自动在 `.exe` 同级目录释出 `rules/flash_rules.yaml`，战队后续踩到新坑可直接编辑该 YAML 文件并在软件内点击「热重载规则库」生效。

### 方式 2：源码运行（开发者 / 二次开发）
要求 **Windows 10/11 + Python 3.10+**。

```powershell
git clone https://github.com/zzz0620/mcu-flash-doctor.git
cd mcu-flash-doctor
pip install -r requirements.txt

# 方式 A：双击一键无黑框启动脚本（自动校验并安装缺失依赖，支持拖入工程目录）
.\start_flash_doctor.bat

# 方式 B：命令行启动 GUI
python main.py

# 方式 C：启动 GUI 并直接加载指定工程
python main.py --project <工程目录路径>
```

### 方式 3：CLI 无头体检（适用于 CI / 终端快速排障）
```powershell
# 自动识别工程并输出 Markdown 报告
python main.py --cli --project <工程目录路径>

# 指定模式、附带报错日志、开启只读硬件探针并导出脱敏报告
python main.py --cli --project <工程目录路径> --mode STM32_CMAKE --log flash_err.log --hw-probe --export report.md
```
> CLI 退出码：`0` 表示无 `FAIL` 阻断项；`1` 表示存在 `FAIL`；`2` 表示输入参数/日志文件无效。

### 本地重新打包 `.exe`
```powershell
pip install pyinstaller
.\build_exe.bat
# 产物位于 dist\MCU_Flash_Doctor.exe
```

---

## 四、桌面界面使用流程（6 大功能页）

1. **顶部工具栏与总判定横幅**：
   - 点击「浏览...」或**直接将工程文件夹 / `CMakeLists.txt` / `.uvprojx` / `.log` 文件拖入窗口**。
   - **「全面诊断 (静态+本机)」**：纯软件层只读体检（几秒完成，无需连板）。
   - **「含硬件探针诊断 (只读)」**：连上调试器与开发板后点击，执行低速只读芯片探测（绝不擦写 Flash）。
   - **「导出排障报告」 / 「复制报告发群」**：生成自动脱敏报告（自动打码 `LIC=`、`token=` 及 `C:\Users\<USER>` 用户名），方便直接发战队群排查。
   - 点击顶部 5 态 KPI 按钮可按 `FAIL / WARN / UNKNOWN / PASS / SKIPPED` 快速筛选条目。
2. **Tab 1 — 诊断详情与修复**：查看任意条目的完整证据链、分步修复指南与可一键复制的修复命令。
3. **Tab 2 — 报错日志粘贴分析**：粘贴 Keil Build Output / OpenOCD / CMake 完整报错文本或导入日志文件，联合当前工程与本机硬件做交叉归因。
4. **Tab 3 — 托管烧录监控**：点击「根据本机环境自动推荐命令」或填入自定义烧录命令，点击「执行并监控烧录」；成功时原样输出，失败时自动截获完整日志并切回 Tab 1 定位根因（支持随时点「中止任务」杀进程树）。
5. **Tab 4 — 本机环境与硬件快照**：分表查看所有 USB 调试器与驱动服务名、活动调试进程与端口、本机全部 OpenOCD 变体能力矩阵、Keil Pack/编译器与 ELF 实测信息。
6. **Tab 5 — 可扩展规则库**：查看全部加载的 YAML 指纹规则，支持一键打开规则目录与「热重载规则库」。
7. **Tab 6 — 芯片救砖 / 硬刷 Flash（高危写操作）**：
   - **模式 1（强连全片擦除）**：STM32 低速 `200 kHz` 强连全片擦除（支持 NRST 硬复位或无 NRST 配合拉高 `BOOT0`/按住复位键）；HPM6750 配合 ISP 拨码（`BOOT0=0, BOOT1=1`）擦除 XPI NOR 前 16 扇区清除坏固件启动头。
   - **模式 2（解除读保护 RDP Level 1，仅 STM32）**：解锁并触发硬件全擦，完成后**务必将开发板断电再重新上电（冷重启）**使 Option Bytes 生效。
   - **模式 3（强连硬写入新固件）**：内置架构防呆（拦截跨架构 ELF）、HEX/ELF 地址区间校验与 `.bin` 基址合法性校验；点击前先点「生成命令与前置操作预览」核对步骤，执行前必须经过二次确认弹窗。

---

## 五、硬件检测与救砖的物理边界

本工具严格区分软件可实证范围与物理硬边界：
- **可实证救活**：STM32 固件关闭 SWD / 低功耗 / H7 供电域锁死、STM32 RDP Level 1 读保护与 WRP 写保护、HPM6750 坏固件启动循环。
- **物理不可测 / 不可靠软件救活**：
  - 当主机、驱动、占口与 OpenOCD 全部正常，但低速及复位模式下均彻底无 SWD/JTAG 应答（且调试器无 VREF 采样）时，软件无法进一步区分「目标板未供电 / 线缆断路接反 / 未共地 / 芯片虚焊烧毁 / 永久锁死」，工具将如实标记 `UNKNOWN（物理边界）` 并提供 5 步硬件测量表（测 `3.3V`、`NRST`、`VCAP` 电压、拉高 `BOOT0` 与串口 ISP 交叉验证）。
  - **STM32 RDP Level 2 (`0xCC`)**、**HPM6750 OTP 熔丝禁用 JTAG** 与**芯片硬件烧毁**为物理不可逆损坏，无法通过软件硬写入恢复。

---

## 六、项目目录与测试

```text
mcu-flash-doctor/
├── main.py                     # GUI / CLI 统一入口
├── start_flash_doctor.bat      # Windows 一键无黑框启动脚本
├── build_exe.bat               # PyInstaller 一键打包脚本
├── mcu_flash_doctor.spec       # PyInstaller 打包规范文件
├── requirements.txt            # Python 依赖清单
├── rules/flash_rules.yaml      # 外部可扩展错误指纹与芯片知识库
├── src/
│   ├── models.py               # 五态诊断、总判定与各层快照数据模型
│   ├── rules_loader.py         # YAML 加载器（兼容源码与 frozen exe 外部热重载）
│   ├── probes/                 # Windows SetupAPI USB/驱动、进程端口、工具链与只读硬件探针
│   ├── analyzers/              # Keil/CMake/OpenOCD/CubeMX/HPM 扫描、ELF/HEX 校验与日志归因
│   ├── engine/                 # 交叉印证引擎、托管执行器、救砖引擎与脱敏报告导出
│   └── gui/                    # PySide6 暗色工程风桌面窗口与后台线程
└── tests/                      # 单元、回归与离屏 GUI 冒烟测试
```

运行全套自动化测试：
```powershell
pytest -v
```
