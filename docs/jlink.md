# SEGGER J-Link 调试后端（Desktop，ARM Cortex-M）

Desktop 版可以直接把 USB 或网络 J-Link 作为 Cortex-M 调试探头使用。它出现在探针下拉列表中，连接后复用现有的源码、反汇编、寄存器、内存、断点、单步和烧录工作流。

## 工作方式

J-Link 后端把 **探针控制/调试通信** 和 **可选的原版 Flash 下载算法** 分开：

1. **直连协议主路径（始终启用）**：探针打开、接口选择、时钟设置、SWD/CoreSight 连接、DP/AP 寄存器访问、目标内存读写、核心寄存器访问、复位控制和调试全部由 [`src-tauri/src/jlink.rs`](../src-tauri/src/jlink.rs) 的原生协议实现直接控制。正常调试期间不加载、也不调用 `libjlinkarm` 进行通信，不依赖 SEGGER 中间层。
2. **原版 J-Link Flash 下载算法（可选，烧录时临时交接）**：当随包 `libjlinkarm` 可用且当前器件存在于 SEGGER 内置器件库时，DLL 仅用于离线查询器件名/Flash 区域，并在执行烧录或整片擦除时临时接管探头：
   - 先关闭直连传输，释放 USB 接口或 TCP socket；
   - 创建临时 SEGGER 会话，按 `Device = <name>` 选择 SEGGER 器件库条目并执行 `JLINKARM_BeginDownload` / `JLINKARM_WriteMem` / `JLINKARM_EndDownload` 或 `JLINK_EraseChip`（原版器件初始化、Flash loader 与擦除/编程算法由 SEGGER 引擎执行）；
   - 烧录/擦除结束后关闭 SEGGER 会话，重新打开直连传输并按原接口与时钟恢复直连调试会话（前端随后执行 `resetHalt` 等常规流程）。
   - 若 `libjlinkarm` 不可用，或所选器件不在 SEGGER 器件库中，则保持直连协议并使用本项目 CMSIS `.FLM` 流程烧录。
3. **纯直连 + CMSIS `.FLM` 回退**：设置 `PROBEX_JLINK_DISABLE_NATIVE_FLASH=1`（兼容旧变量 `PROBEX_JLINK_DISABLE_DLL=1`）可禁用原版 Flash 算法交接，使整个会话（包括烧录）只使用直连协议与项目内置/导入的 CMSIS `.FLM` 算法。

两条路径共用同一套 ProbeX V2.0 会话和前端工作流。协议细节与逆向提取结果见 [J-Link V9.62 设备通讯协议](jlink-9.62-device-protocol.md)。

### 直连协议主路径

实现位于 [`src-tauri/src/jlink.rs`](../src-tauri/src/jlink.rs)（`RealJLinkPort` / `JLinkSession`），不依赖 SEGGER 二进制即可连接和控制探头。

- **USB 传输**：通过 `nusb` 直接枚举 SEGGER 厂商 ID `0x1366` 的 USB 设备。优先选择接口描述符为 `bInterfaceClass=0xFF / bInterfaceSubClass=0xFF / bInterfaceProtocol=0x02`（J-Link 原生 Bulk 协议接口）的 Bulk IN/OUT 端点；若旧固件没有该描述符布局，则回退到接口 0 的 Bulk IN/OUT。写按 2048 字节分块，Linux 需要用户态 USB 访问权限。
- **TCP/IP 传输**：直接连接 `19020` 端口（或 `host:port` / `JLINK-IP:...` 指定地址）。读取 4 字节握手头 `[status][u16 version][len]` 与欢迎字符串；`status=0xFE` 读取错误文本；`status=2`（加密/认证会话）当前返回明确的不支持错误；`version < 41001` 使用旧版 type 1/2/3 帧协议（XOR 链编码），`V4.10.1+` 使用原始字节流并在命令包前加 `0x07` 前缀。
- **协议层**：
  - `0x01` 读取固件/版本字符串；
  - `0x05` 设置 SWD 时钟（kHz）、`0x07` 查询探头状态；
  - `0xc7` 选择 SWD 接口、`0xe8/0xed/0xf0/0xc0` 读取能力/硬件版本；
  - `0xcf` 原始 SWD I/O（267 位线复位/JTAG-to-SWD 切换序列、13 位写请求 + 40 位数据）；
  - `0x1a` DAP/CPU2 批量帧：连接时的 ABORT/CTRL-STAT 上电初始化、10 字节 DAP 会话开始帧、DP/AP 寄存器读写，以及通过 AP TAR/DRW 配对完成目标内存读写（每次批处理最多 32 个字，32 位宽）；
  - `0xdd`/`0xdc` 置位/释放目标复位引脚。
- 前端仍使用现有 ProbeX V2.0 会话与 Arm CoreSight 帧；后端把其中所需的 Cortex-M 子集翻译为上述原生协议：
  - SWD 连接、查询和释放；
  - 目标内存读写；
  - DP/AP 寄存器访问（DP SELECT、AP CSW/TAR/DRW，以及通过 DP SELECT 选择辅助 AP 后的寄存器访问）；
  - `DCRSR`/`DCRDR` 核心寄存器访问（包括 `xPSR`、`MSP`、`PSP` 和特殊寄存器打包值）；
  - 目标复位引脚控制。

直连路径的连接流程：

1. 打开探头并读取版本字符串。
2. 选择 SWD 接口并设置时钟（5 kHz–50 MHz 范围内钳制）。
3. 发送 10 字节 DAP 会话开始帧（`0x1a 00 00 00 01 00 00 00 00`，4 字节应答），使后续单描述符 DAP 操作生效。
4. 发送 267 位 SWD 线复位 / JTAG-to-SWD 切换序列，写入 ABORT=`0x1e` 和 CTRL/STAT=`0x50000000`。
5. 发送两帧通用 J-Link DAP 初始化批处理（7 项和 9 项），完成 Cortex-M 调试端口上电。
6. 读取 DPIDR 作为目标 ID；目标无响应（DPIDR 为 0/全 1 或状态失败）时返回明确的连接错误。

内存读写不依赖 SEGGER 器件数据库或 `0xc4`/`0xc5` 配置命令：直连路径通过 DAP 批量帧按字写入 AP TAR，再成对读写 AP DRW（`[写 TAR, 读 DRW]` / `[写 TAR, 写 DRW]`）。脉冲复位仍使用探头的 `0xdd`/`0xdc` 命令。该路径只做通用 Cortex-M SWD 初始化，不会执行器件专属的 SEGGER `ExecCommand` 初始化序列；这类目标需要自身处于可调试状态，或由 DFP `SetupTarget` 钩子通过 AP 寄存器/内存访问完成。

### 原版 Flash 下载算法的交接与边界

- 动态库由 Tauri 资源打包，macOS 位于 `ProbeX Insight.app/Contents/Resources/resources/jlink/macos/libjlinkarm.9.62.0.dylib`（源文件在 [`src-tauri/resources/jlink/`](../src-tauri/resources/jlink/)），应用运行时通过 `libloading` 加载。
- 查找顺序：环境变量 `PROBEX_JLINK_LIBRARY` → 应用资源目录 `resources/jlink` / `jlink` → 可执行文件相邻目录 → 开发目录 `src-tauri/resources/jlink` → 本机安装目录（`/Applications/SEGGER/JLink*`、`C:\Program Files\SEGGER\JLink*`、`/opt/SEGGER/JLink*`）。
- 仅查询器件信息：`JLINKARM_DEVICE_GetIndex` / `JLINKARM_DEVICE_GetInfo` 获取器件名与 Flash 区域，用于 `probex_jlink_status` 上报 `nativeFlash`、`device`、`flashAreas`。
- 烧录交接：`probex_jlink_program` / `probex_jlink_erase_chip` 调用 `JLinkSession::program_flash` / `erase_chip_native`，先校验每个镜像段完全位于 SEGGER 器件库声明的 Flash 区域内，再关闭直连传输并临时打开 `SeggerFlashPort`（`JLINKARM_OpenEx` → 选择探头 → `JLINKARM_TIF_Select` → `JLINKARM_SetSpeed` → `JLINKARM_ExecCommand("Device = ...")` → `JLINKARM_Connect` → `JLINKARM_CORESIGHT_Configure`）。烧录结束后无论成功与否都会尝试重建直连会话；恢复失败会作为错误返回。
- 前端通过 `probex_jlink_status` 确认当前会话是否支持原版 Flash 交接；`mode` 始终报告 `direct`，`native_flash` 表示可选原版 Flash 引擎是否可用。原版引擎只用于 Flash 操作，不参与日常调试通信。
- 许可说明见 [`src-tauri/resources/jlink/README.md`](../src-tauri/resources/jlink/README.md)。与 J-Link 原版下载算法的差异、覆盖对比见 [J-Link Flash 下载算法对照核查](jlink-flash-audit.md)。

## 前提条件

1. **不需要**目标机器另行安装 SEGGER J-Link Software Pack：日常调试无需任何 SEGGER 二进制；若要使用原版 Flash 下载算法，应用已打包 `libjlinkarm`。若分发包缺少对应平台的动态库，或器件不在 SEGGER 器件库中，会自动使用直连协议 + CMSIS `.FLM` 烧录。
2. 分发 `libjlinkarm` 及使用 SEGGER 原版 Flash 引擎属于使用/再分发 SEGGER 专有软件，需遵守 SEGGER 许可；详见 [`src-tauri/resources/jlink/README.md`](../src-tauri/resources/jlink/README.md)。
3. 接入 J-Link（USB 或网络均可），并确保没有 `JLinkExe`、J-Link GDB Server 或其他程序占用同一探头；原版 Flash 算法交接期间会短暂独占探头。
4. 目标板供电正常（J-Link 能检测到 VTref），SWD 接线正确。
5. 使用网络 J-Link 时，在 **Hardware & Flash** 面板的“J-Link 网络地址”中输入 `192.168.1.34` 或 `host:19020`，然后点击“添加”并重新扫描。也可以在启动应用前设置 `PROBEX_JLINK_IP` 或 `PROBEX_JLINK_IPS`（多个用逗号分隔），后端会把这些地址直接加入探针列表。
6. 以 STM32H743XI 为例，可在目标选择器中搜索 `STM32H743XIHx` 或 `STM32H743XI`（内置 Cortex-M 目录中的 2 MiB Flash 型号），再选择 SWD 连接。

## 当前支持的调试路径

- **接口**：ARM Cortex-M 的 SWD。JTAG 连接当前返回不支持错误（前端目前只发布 SWD 能力）。
- **基础调试**：连接/附加、暂停、继续、单步、复位暂停、读写寄存器、读写目标内存。
- **断点**：复用 `probex-cortex` 的 FPB 硬件断点和经校验的 RAM 软件断点流程。
- **烧录**：默认直连协议调试；检测到可用 SEGGER 器件库条目时，烧录/整片擦除临时交接给 SEGGER 原版 Flash 下载算法，之后恢复直连会话；禁用交接、动态库不可用或器件不在库中时，通过直连协议运行 CMSIS `.FLM` 流程并执行原先的器件身份、安全域和地址校验。
- **GDB / MCP**：使用同一套原生会话时，只依赖上述内存/寄存器帧的功能可用。
- **SignalWave（各组 Live Scope）**：J-Link 会话不发送 ProbeX 的 `STRICT_DUMP` 硬件采样流，而是通过现有的主机轮询路径逐次读取目标 RAM；采样率取决于 J-Link 链路和轮询开销。

## 已知限制

- 尚未支持 HPMicro RISC-V 目标（`ENUM_DEBUG_TRANSPORTS` 只发布 ARM SWD）。
- 尚未把 JTAG 界面开放到前端；`ARM_OP_ATTACH_JTAG` 等 JTAG 帧目前仍不会用于前端连接流程。
- 直连 TCP 支持 V4.10.1+ 原始流协议和旧版 type 1/2/3 帧协议；`status=2` 的加密/认证会话会返回明确的不支持错误。
- 直连协议不支持依赖 SEGGER 器件库的器件专属初始化/解锁流程（不使用 `ExecCommand` 初始化或 `0xc4/0xc5` CPU 模块配置）；DFP `SetupTarget` 钩子本身仍可通过 DP/AP 寄存器与 AP 内存访问执行（AP 选择依赖 DP SELECT）。原版 Flash 交接时由 SEGGER 引擎自行执行器件初始化。
- 原版 Flash 交接要求当前直连会话处于已连接状态并记录有效时钟；如果用户修改了复位保持状态，交接结束后会尽力恢复。
- 当前打包资源包含 macOS arm64 版 `libjlinkarm`；Windows/Linux 若需原版 Flash 下载算法，打包前需按资源目录说明放入官方对应平台的 `JLinkARM.dll` / `libjlinkarm.so`。缺少动态库时直连调试与 CMSIS `.FLM` 烧录仍可工作。
- 目标内存帧始终按 32 位字访问；对宽度敏感的器件寄存器需要由目标侧或 DFP 脚本自行处理。
- 尚未支持多 AP 目标的高层内存路由、SWD 多 drop 的 `TARGETSEL`、`EXECUTE_DAP_BATCH` 批量 DAP 操作及外部 DFP 烧录脚本；相关帧会返回 `UNSUPPORTED_OPCODE` 并中止对应操作。依赖批量的 TrustZone 安全视图切换和 ARM 上下文中需要 FPU/AP 批量的部分仍不可用。
- J-Link 的探针电压、GPIO、SWO、原生 RTT 流和 SystemView 采集尚未接入；`STRICT_DUMP` 探针侧硬件定时采样也未实现，SignalWave 改用主机内存轮询。未实现的帧不会伪装成成功。
- **实板状态**：直连协议已在 J-Link Pro（`192.168.1.34:19020`）+ STM32H743XI 上通过完整在线测试（DPIDR `0x6ba02477`、AP2 IDR `0x54770002`、寄存器/内存/核心寄存器、暂停恢复、DFP `SetupTarget`）。原版 Flash 下载算法的器件库解析与交接流程已通过单元测试；完整烧录交接仍需真实 J-Link 探头 + 目标板在线验证。

## 验证

```bash
# J-Link 后端与回归测试（含动态库加载/器件库解析、原生协议帧比对、伪服务器往返、直连主路径选择）
cargo test --manifest-path src-tauri/Cargo.toml --lib jlink::

# 前端类型、协议与工作台测试
npm run lint
npm test

# 已连接 J-Link Pro + STM32H743XI 时的在线冒烟测试
PROBEX_JLINK_IP=192.168.1.34 PROBEX_JLINK_DEVICE=STM32H743XI \
  cargo test --manifest-path src-tauri/Cargo.toml --lib live_jlink_ip -- --ignored --nocapture
```

如果下拉列表没有出现 J-Link：

0. 网络 J-Link 先在终端确认 `nc -vz 192.168.1.34 19020` 或 `ping` 可达，并在面板中添加该地址；
1. 确认没有 `JLinkExe`、J-Link GDB Server 或其他调试器占用该探头（USB 设备被占用时无法 claim 接口）；
2. 检查目标板供电和 SWD 接线；若 J-Link 报告 `VTref=0.000V`，说明目标板没有检测到参考电压；
3. 查看 Probe & Flash 面板的会话日志中的应用错误文字。
