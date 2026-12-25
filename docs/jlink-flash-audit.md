# J-Link Flash 下载算法对照核查（本机 J-Link V9.62）

核查日期：2026-12-24。对象：本仓库 Desktop 的 J-Link 直连后端与本机安装的 SEGGER J-Link 上位机软件（`/Applications/SEGGER/JLink_V962`，J-Link Commander / DLL V9.62，`libjlinkarm.9.62.0.dylib`）。

## 后续实现（直连协议 + 可选原版 Flash 算法交接）

当前实现已把两者解耦：

- **日常通信全部走直连协议**：探针连接、CoreSight/SWD、内存/寄存器、复位等由 `RealJLinkPort` 直接通过 USB/TCP 协议控制，不再由 `libjlinkarm` 中间层转发。
- **原版 Flash 下载算法按需交接**：当随包 `libjlinkarm` 可用且器件存在于 SEGGER 器件库时，DLL 只离线解析器件名/Flash 区域；执行烧录/整片擦除时临时关闭直连传输，交给 SEGGER 引擎执行 `JLINKARM_WriteMem` 触发的原版下载算法或 `JLINK_EraseChip`，结束后恢复直连会话。动态库不可用、器件不在库中或设置 `PROBEX_JLINK_DISABLE_NATIVE_FLASH=1`（兼容 `PROBEX_JLINK_DISABLE_DLL=1`）时，保留直连协议 + CMSIS `.FLM` 下载路径。
- 实现位置：`src-tauri/src/jlink.rs`（`RealJLinkPort` / `JLinkSession` / `SeggerFlashPort`）、`src-tauri/src/probex_usb.rs`（`probex_jlink_status/program/erase_chip`）、`src/controllers/probeSessionController.ts`、`src/engine/jlinkTarget.ts`；动态库位于 `src-tauri/resources/jlink/`。
- 下方“核查结果”记录原差异与覆盖数据，说明为何不能简单地“全部移植”闭源 loader，以及为何采用运行时交接。

## 核查结论（接入前）

**不一致。**

- 当前代码没有使用 SEGGER 的器件库和内置 Flash 下载算法。J-Link 在本项目里只是 SWD/DAP 传输通道，烧录仍由本项目的 CMSIS `.FLM` 流程完成：把 `.FLM` 下载到目标 RAM，调用 `Init` / `EraseSector` / `ProgramPage` 等入口。
- 原版 J-Link 上位机使用 `libjlinkarm` 内置器件数据库和 SEGGER 自己的 Flash loader / 器件初始化脚本；对器件 Flash 区间的写访问会被 DLL 拦截并交给它自己的算法执行。
- 因此两者的算法二进制、器件初始化序列、目标覆盖范围都不同。不能简单认为“同样通过 J-Link 烧录”就是同一套下载算法。

## 证据

### 1. 当前代码的 J-Link 路径

- [`src-tauri/src/jlink.rs`](../src-tauri/src/jlink.rs) 只实现了这些固件命令：`0x01` 版本、`0x05` 设速、`0x07` 状态、`0x1a` DAP 批量、`0xc7` 选接口、`0xcf` SWD I/O、`0xdd/0xdc` 复位。没有任何器件选择、Flash 下载或 Flash loader 命令。
- `device_hint` / `core_hint` 只被保存，`RealJLinkPort::connect` 没有把它们发给探头；也没有发器件专属初始化序列。
- [`docs/jlink.md`](jlink.md) 明确写着：“这条路径只做通用 Cortex-M SWD 初始化，**不使用 SEGGER 的器件数据库**”，烧录“复用现有 Cortex-M Flash 算法流程（通过目标内存/寄存器操作运行 FLM）”。

### 2. 原版 J-Link 的器件覆盖

用本机 `JLinkExe` 的内置导出命令取得器件表（无需连接探头）：

```bash
printf 'ExpDevListXML /tmp/jlink-devices.xml\nExit\n' > /tmp/jl.jlink
JLinkExe -NoGui 1 -CommanderScript /tmp/jl.jlink
```

导出结果统计：

| 项目 | 数量 |
| --- | ---: |
| `DeviceInfo` 总数 | 14,537 |
| 其中 `Core` 以 `Cortex-M` 开头 | 11,222 |
| 其中有 `FlashBankInfo` | 10,774 |
| Cortex-M 器件 Flash Bank 总数 | 26,621 |
| Cortex-M 器件涉及厂商 | 69 |

导出 XML 只含地址、容量、内核等元数据，**不包含** loader 路径、loader 二进制或器件初始化脚本；这些在 `libjlinkarm` 内部，不通过该接口暴露。

### 3. 本项目内置目录的覆盖

[`src-tauri/vendor/probex-backend/assets/programmer-catalog.zip`](../src-tauri/vendor/probex-backend/assets/programmer-catalog.zip) 的 `devices.json`：

| 项目 | 数量 |
| --- | ---: |
| 记录总数 | 23,264 |
| Cortex-M 记录 | 15,390 个去重名称（23,036 条记录） |
| `.flm` 算法文件 | 483 |
| 厂商数 | 39 |

文档口径的内置可编程目录为 7,192 条器件/处理器记录、8,085 个 Bank（见 [`cortex-catalog-coverage.md`](cortex-catalog-coverage.md)）。即便按更宽口径的原始 `devices.json` 去重名称比较：

- 与本机 J-Link 的 11,222 个 Cortex-M 器件名重叠：**4,334**
- J-Link 有、本目录原始记录中没有的名称：**6,888**

（名称相同也不代表算法一致：本项目用厂商 CMSIS `.FLM`，原版用 SEGGER 自己的 loader。）

## 为什么没有直接“全部移植”

1. **许可**：原版内置 Flash loader 和器件初始化脚本是 SEGGER 随 `libjlinkarm` 分发的闭源二进制，无法在未取得 SEGGER 授权的情况下提取并重新打包进本 BSD-3-Clause 仓库。仓库现有算法都保留了来源与许可声明（[`public/dfp-flash-NOTICE.txt`](../public/dfp-flash-NOTICE.txt)）。
2. **技术**：本机导出接口不含 loader 与器件/脚本的对应关系；`libjlinkarm` 内部器件条目超过 10,000 个，对应大量独立 loader 及器件专属初始化脚本，不是一次可核对、可测试的移植量。
3. **安全**：Flash 算法直接擦写目标存储；把未知或近似算法绑定到错误器件会误擦/误写。没有真实目标验证和来源确认的批量移植不可接受。

## 可行替代路径

- **导入已获许可的 loader**：`probex-cortex` 的 `Catalog::load` 已能解析 J-Link `<Database>` XML（`ChipInfo` / `FlashBankInfo` / 带 `LoaderInfo` 的 `FLASH_ALGO_TYPE_OPEN`）。对于 SEGGER DSK 或厂商以 `JLinkDevices` 形式提供的 CMSIS 兼容 loader，可以在获得许可后接入。注意：桌面 UI 的 `cortex_pack_import` 目前只接受 `.pack` / `.zip`，尚未把该 XML 路径暴露到界面。
- **扩充开放 CMSIS 目录**：按现有流程从芯片厂商公开的 DFP/CMSIS-Pack 提取 `.FLM`，完成许可核对、器件绑定与实板验证后合入。这是唯一可随本仓库分发、且符合现有许可模型的“移植原版支持芯片”的路径。
- **运行时依赖原版 DLL**：若允许用户本机安装 J-Link 软件包并调用 `libjlinkarm`，可直接复用其器件库和算法，但这与当前“直连协议、不依赖 SEGGER 二进制”的设计目标相反，且需要用户自行遵守 SEGGER 许可。
