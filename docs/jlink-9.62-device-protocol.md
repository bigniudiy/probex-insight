# SEGGER J-Link V9.62.0 设备通讯协议逆向技术文档

> 样本：
> - `/Applications/SEGGER/JLink_V962/JLinkExe`（Mach-O arm64，480,960 B，SHA-256 `834854e9ef42a33269fbb06c90a70834383280bdac9b9afda38c48e2128a4baa`）
> - `/Applications/SEGGER/JLink_V962/libjlinkarm.9.62.0.dylib`（Mach-O arm64，26,349,632 B，SHA-256 `570ef2bf721176750bc724b460735f7c605be62f752e43ab84f40173c0ed644e`）
>
> 方法：静态逆向（IDA Pro 9.4 + Hex-Rays、Mach-O 符号/字符串、Capstone 交叉验证）。除特别说明外，所有多字节整数均为 **小端（little-endian）**。文中地址均为 dylib 内的虚拟地址（本 dylib 的 `__TEXT/__DATA` 文件偏移与虚拟地址一致）。标注“推断/未完全确定”的部分表示只恢复了线格式，但语义字段名或密钥算法未做运行时动态确认。

---

## 1. 两个文件的职责

### 1.1 JLinkExe

`JLinkExe` 是一个 **加载器 + 命令行前端（J-Link Commander）**，本身不实现与 J-Link 探头通信的底层协议：

- 导出 673 个 `JLINKARM_*`/`JLINK_*` API 桩函数；这些桩函数通过 `dlopen`/`dlsym` 动态绑定 `libjlinkarm*.dylib`（字符串中可见 `libjlinkarm.dylib`、`/Applications/SEGGER/JLink/%s.5.dylib`）。
- 含 Commander 命令解析、脚本解释、参数解析、USB/IP 选择提示等字符串（如 `USB [<SN>]`、`IP <IPAddr|RemoteServerString>`、`ShowEmuList`、`Connect`、`RTT`、`SWO` 等）。
- 真正的 USB/TCP 传输、命令编解码、探头固件交互全部位于 `libjlinkarm.9.62.0.dylib`。

### 1.2 JLinkExe 的 CLI/脚本层

反编译 `JLinkExe` 可见其内建 Commander/脚本命令集合（`Connect`、`USB [<SN>]`、`IP <IPAddr|RemoteServerString>`、`IPAddr`、`ShowEmuList`、`Device`、`Speed`、`RTT`、`SWO`、`Exec`、`Mem/Mem8/16/32`、`Regs`、`ReadAP/ReadDP/WRITEAP`、`Reset`、`Halt/Go/Step`、`Erase/Loadfile/Save`、`SetRTTTelnetPort` 等），并带有 `-CommanderScript`、`-JLinkScriptFile`、`-ExitOnError` 等启动参数。它只负责解析这些命令并调用动态库导出的 `JLINKARM_*` API；串口/TCP 原始字节、命令 opcode 与子命令、设备枚举（USB SN、IP 广播/扫描）都在 `libjlinkarm.9.62.0.dylib` 中实现。因此本协议文档以 `libjlinkarm.9.62.0.dylib` 为协议提取对象，`JLinkExe` 仅作为调用入口与参考。

### 1.3 libjlinkarm.9.62.0.dylib

核心动态库，导出 636 个公开 API（`JLINKARM_*`、`JLINK_*`、`JLINKARM_RTTERMINAL_*` 等），内部包含：

1. 直连 J-Link 探头的 **USB Bulk / USB HID / CMSIS-DAP 适配层**；
2. **TCP/IP、Tunnel、J-Link Connection Server** 适配层；
3. 顶层 **命令协议（CMD opcode + 子命令 + 参数）**，并在 `sub_163E80` 中带有完整的命令名称/子命令解析表（用于网络/传输日志）；
4. 固件升级、配置区（Config/OTS）、RTT/HSS、SWO/RAWTRACE/POWERTRACE、File I/O、SPI、PIN、FLASHDL、PCode、C2、CoreSight 等扩展命令；
5. 内嵌的 CPU 模块/PCode 运行时、Web 控制面板 HTTP 服务、RTT Telnet 服务、固件镜像数据（因此 dylib 体积很大）。

---

## 2. 协议分层

```
+--------------------------------------------------------------+
| 公开 API: JLINKARM_* / JLINK_*                                |
+--------------------------------------------------------------+
| 命令层: [opcode][payload...]                                  |
|   - 顶层 opcode 0x00..0xFF                                    |
|   - 子命令/参数由各命令处理器直接构造                          |
+--------------------------------------------------------------+
| NET 层 (统一读写接口)                                          |
|   NET_Read   (sub_1374FC / sub_137E10 重同步)                  |
|   NET_Write  (sub_137648)                                     |
|   NET_WriteRead (sub_137850)                                  |
|   USB 锁 / 超时 / 统计记录 (sub_1638DC/sub_163B08)             |
+---------------------------+----------------------------------+
| USB 适配 (0x12418F8 表)   | TCP/IP / Tunnel 适配 (0x12366B0)  |
| - USB Bulk (IOKit)        | - 老协议: 帧 1/2/3 + XOR 链       |
| - USB HID                 | - 新协议: 原始字节流 + 0x07 命令前缀|
| - CMSIS-DAP               | - status=2 时叠加 16 字节流加密    |
+---------------------------+----------------------------------+
| Connection Server 模式 (dword_2320B04 != 0)                    |
|   API 调用经 TCP 转发到 J-Link Connection Server (API ID 1000+) |
+--------------------------------------------------------------+
```

关键内部入口：

| 功能 | 地址 | 说明 |
|---|---|---|
| `JLINKARM_Communicate` / `CommunicateEx` | `0xEC3B4` / `0xEC240` | 原始透传/命令通道；非 Server 模式转 `sub_13797C` |
| `NET_Read` | `0x1374FC` | 读 `len` 字节；调用传输 vtable[4] |
| `NET_Write` | `0x137648` | 写 `len` 字节，按 `0xC000` 分块；调用 vtable[8] |
| `NET_WriteRead` | `0x137850` | 一次写+读；调用 vtable[9]；`isCommand` 参数保留 |
| 重同步 | `0x137E10` | 发送 `0x01` 探测版本并丢弃/对齐残留字节 |
| 命令名解析 | `0x163E80` | 从 trace 记录反推所有 CMD 名称及子命令 |
| 打开传输 | `0x1379B4` | 解析 `host[:port]` / `tunnel:...`；默认 TCP 端口 19020 |
| TCP 连接/握手 | `0x139638` | 直连 IP / Tunnel Server / 认证 / 选择协议变体 |
| 握手读欢迎串 | `0x13B7F8` | 4 字节头 + 字符串 |
| USB Bulk 打开 | `0x28D9D8` | IOKit `IOUSBDevice`，筛选 `0xFF/0xFF/0x02` 接口，找 Bulk IN/OUT |
| USB Bulk 读/写/写读 | `0x28EE98` / `0x28E258` / `0x28E320` | 同步/异步管道调用，默认超时 5000 ms |
| USB 写线程 | `0x28ED8C` | `USBBULK_WriteThread` |
| 传输 vtable | `0x12418F8` (USB), `0x12366B0` (NET) | 统一函数指针接口 |
| USB 类 vtable | `0x12419A8` / `0x1241A20` / `0x1241A98` | USB Bulk / USB HID / CMSIS-DAP |

NET/传输 vtable 的统一槽位语义（`off_18BBB58`）：

- `[0]` 关闭/释放；`[2]` 是否忙/锁定；`[4]` Read；`[8]` Write；`[9]` WriteRead；
- `[10]` 设置锁/流量控制；`[11]` 清空接收缓冲；`[13]` Close（NET 关闭时发送 `0x05`）；
- `[15]/[16]` 暂停/恢复（USB 暂停读/写线程）；
- `[22]` 其它状态回调（NET）。

---

## 3. 传输层

### 3.1 USB Bulk（原生 J-Link / J-Trace）

**设备枚举与接口（`0x28D9D8`）：**

- 使用 IOKit 匹配 `IOServiceMatching("IOUSBDevice")`。
- 厂商 ID：`0x1366`（十进制 4966，SEGGER）。
- 在接口描述符中寻找：
  - `bInterfaceClass = 0xFF`
  - `bInterfaceSubClass = 0xFF`
  - `bInterfaceProtocol = 0x02`
- 通过 `GetPipeProperties` 查找 Bulk 类型管道：
  - 一个 **Bulk IN**（方向 1），一个 **Bulk OUT**（方向 0）；分别记录管道索引和 `wMaxPacketSize`。
- 打开后创建 `USBBULK_WriteThread`，写请求先进入队列，由线程调用 IOKit 的 `WritePipeTO`；读由 `sub_28EE98` 直接调用 `ReadPipeTO`。
- 默认超时：`5000 ms`（对象偏移 `+65624` 写入 `0x1388`）；单次最大写分块 `0xC000`（49152 字节）。
- 写长度若正好是 `maxPacketSize` 的整数倍且对象标志允许，会发送 ZLP（0 长度包）以结束 USB transfer。

**USB 变体：**

| 设备类型字段（对象+328） | 适配 vtable | 说明 |
|---|---|---|
| 0 | `0x12419A8` | 原生 USB Bulk（IOKit） |
| 2 | `0x1241A20` | USB HID（有 `USBHID worker thread`、`USBHID GetList thread`） |
| 6 | `0x1241A98` | CMSIS-DAP USB 设备（`CMSIS-DAP USB device list`） |

**传输方式：**

- 每条命令是一个 USB Bulk OUT transfer，内容为 `[opcode][payload...]`（见第 4 节）。
- 响应是一个/多个 Bulk IN transfer；定长响应直接由 `ReadPipeTO` 读取固定字节数；变长响应由命令自行先读长度字段（`u16`/`u32`）再 `NET_Read` 剩余数据。
- 无额外全局包头/校验；USB transfer 边界本身提供消息边界。
- 打开/重同步时发送单字节 `0x01`（CMD_VERSION）并读 2 字节长度 + 固件字符串；`0x137E10` 在失步时循环发送 `0x01` 字节并逐字节丢弃直到对齐。

### 3.2 TCP/IP 直连（默认端口 19020）

`sub_1379B4` 解析连接字符串：

- 普通 `host[:port]`；缺省端口 **19020**。
- 支持 `tunnel:...` 语法进入 Tunnel 模式（见 3.3）。
- 连接超时：建连等待约 3000 ms（直连）/1500 ms（Tunnel 连接阶段）；socket 读/写超时初始设置 10000 ms。

#### 3.2.1 握手/欢迎串（`sub_13B7F8`）

连接建立后，**服务端/探头先发** 4 字节头 + 变长 ASCII 串：

```
偏移  长度  字段
0     1     status     连接状态：0=OK；2=OK 且可能启用加密/认证；254=超过最大连接数(后跟错误串)；其它非 0/2 = 失败
1     2     version    u16 LE 协议版本（十进制编码：major*10000 + minor*100 + patch，例如 96200 = 9.62.0；阈值 41001 = V4.10.1）
3     1     len        欢迎字符串长度（0..255）
4     len   string     例如 "Connected with ..." / "J-Link ..." / "Flasher Hub ..." / "Remote Server ..."
```

- 若 status==254，随后再读 `u32 len`（1..0x1F2）+ `len` 字节错误文本；日志显示 `Max. Number of connections exceeded`。
- `string` 中出现 `"Remote Server"` => `dword_23213A0=1`；出现 `"Flasher Hub"` => `dword_1ADEC08=1`。
- 如果 status 含除 bit1 以外的位（`status & ~2 != 0`），直接失败。

#### 3.2.2 协议代际与帧格式

根据握手 `version` 选择两套线格式：

##### A. 旧帧协议（`version < 41001`）

由 `sub_13B06C`（写）、`sub_13B22C`（读）、`sub_13B46C`（写读）实现。

- **XOR 链编码**（用于请求/响应负载）：
  ```
  prev = 0xFF
  for i in 0..n-1:
      enc[i] = plain[i] ^ prev
      prev   = plain[i]        # 注意: prev 使用明文，不是密文
  ```
  解码完全相同（`plain[i] = enc[i] ^ prev; prev = plain[i]`）。

- **Type 1：Read 请求**（`sub_13B22C`，仅请求 3 字节）：
  ```
  01 <u16 max_len>
  ```
  随后读取响应：`<u16 resp_len>`（必须等于请求 len）+ `resp_len` 字节（XOR 链解码）。

- **Type 2：Write 请求**（`sub_13B06C`，无响应）：
  ```
  02 <u16 tx_len> <xor_chain(tx_payload)>
  ```

- **Type 3：WriteRead 请求**（`sub_13B46C`）：
  ```
  03 <u16 tx_len> <u16 rx_len> <xor_chain(tx_payload)>
  ```
  响应：
  ```
  <u16 rx_len> <xor_chain(rx_payload)>     # rx_len 必须等于请求中的 rx_len
  ```

- **首包前缀**：若 `byte_1AEEC18 == 1`（非普通模式或 `Flasher Hub`），第一个发出的帧前额外加 `04 01` 两字节。
- **关闭**：关闭连接时发送单字节 `05`（仅当已发过至少一个包）。

##### B. 新原始流协议（`version >= 41001`）

由 `sub_13A934`（写）、`sub_13AA50`（读）、`sub_13AB28`（写读）实现。

- 不再是 type 1/2/3 帧；数据直接是命令/响应字节流。
- 当 `isCommand == 1` 时，在命令负载前写 **`0x07`** 前缀；原始数据续传（`isCommand == 0`）不加前缀。服务端据此区分“新命令”与“命令的原始数据段”。
- 首包仍可能有 `04 01` 前缀（同旧协议规则）。
- 关闭连接发送 `0x05`。
- 读写依靠具体命令语法决定边界（定长字段/长度字段），无统一长度头。

##### C. 加密流模式（`version >= 41001 && status == 2`）

由 `sub_13AC48`（写）、`sub_13AE84`（读）、`sub_13AF40`（写读）实现，位于 B 的原始流之上：

- 构造 `[首包 04 01 可选][isCommand? 07][payload...]`，然后对整个缓冲区做逐字节 XOR 加密：
  ```
  out[i] = raw[i] ^ key[(stream_pos + i) & 0x0F]
  ```
  其中 16 字节密钥来自 `unk_1ADEAB0 + 64`；每加密/解密 16 字节调用一次状态推进函数 `sub_1A4FF0(unk_1ADEB08, ...)`，索引归零。读方向同样逐字节解密。
- 初始 16 字节密钥/状态来源：
  - Tunnel 且带认证串：由 `sub_233230` 使用 8 字节 nonce + 认证串等派生出 64 字节状态，再用 `sub_1A4F48` 初始化，随后 `sub_1A4FF0` 推进；
  - 直连 TCP status==2 时使用同一套已初始化的流密钥机制（未在静态代码中看到明文固定密钥；`sub_233230` 的完整密钥算法未逐指令还原）。
- 说明：该层是 XOR 流混淆而非现代 AEAD；没有逐包 MIC/签名验证。不要把 status==2 当作安全传输。

### 3.3 Tunnel 协议（J-Link Tunnel Server）

入口在 `sub_1379B4`（解析 `tunnel:<id>:<auth?>:<...>:<port>`）与 `sub_139638`（连接流程）。

- 默认 Tunnel Server 主机：`jlink-europe.segger.com`；端口由连接串/调用方指定，缺省沿用 19020。
- 连接建立后的注册/认证流程（观察到）：
  1. 发送 `u32 0x55667788`（字节 `88 77 66 55`）+ 标识字段，读 `u32` 状态；
     或另一分支发送 `u32 0x002710AA`（字节 `AA 10 27 00`）+ `u32` 状态。选择取决于标识串格式（与 `a1+724` 认证串及标识前缀有关）。
  2. 发送 TLV/记录形式的注册信息（标签 0/1/2、标识串、可选认证串）。
  3. 若配置了认证串（`a1+724` 非空）：
     - 发送 32 字节认证摘要（`sub_24843C`，SHA-256 类算法，输入含 8 字节 nonce + 认证串）；
     - 读取 `u32` 状态 + 握手欢迎串；
     - 状态为 2 时，用 `sub_233230` 派生 64 字节加密状态，进入 3.2.2-C 的加密流模式。
- 错误码 `-2/-3/-4` 对应文字：
  - `-2`：`No J-Link with identifier "..." found`
  - `-3`：`J-Link with same identifier ... already registered`
  - `-4`：`There is already another client connected to J-Link with identifier "..."`
- 握手超时提示与直连类似（`Timeout while connecting to tunnel server` / `Timeout while registering`）。

### 3.4 J-Link Connection Server 模式

当全局 `dword_2320B04 != 0` 时，DLL 不直接访问探头，而是通过 TCP 与 J-Link Connection Server / Remote Server 通信。所有公开 API 会把调用序列化为：

```
请求（客户端 -> Server）:
  <u32 payload_len> <payload payload_len bytes>
  payload 内部由 Connection Server 自己的命令字节/API 调用 ID 与参数组成；
  DLL 里的 API ID 常见 1000..1240（例如：
    1005 GetFirmwareString, 1006 Connect, 1007 GetHardwareVersion,
    1008 ReadMem, 1025 WriteMem, 1044 SetSpeed, 1046 IsConnected,
    1063 GetSN, 1090 HSS_GetCaps, 1095 RTT_Read, 1096 RTT_Write,
    1097 RTT_Control, 1123 POWERTRACE_Control, 1127 GetId,
    1200..1239 扩展/FLASHDL/PIN/FileIO 等 API），
  由 `sub_285A80`(u32) / `sub_285B2C`(u64) / `sub_285884`(bytes) /
  `sub_285928`(u8) 写入输出缓冲，`sub_28584C` 冲刷到 socket。
```

- 服务端主循环 `SERVER_Process`（`0x14F82C`）：读 4 字节长度 → 读 payload → 按 payload 首字节选择外层命令分发表（`off_1237810`，索引 0..0x14，含 `SERVER_CMD_NET_WRITE_READ`、`SERVER_CMD_NET_LOCK_UNLOCK`、`SERVER_CMD_GET_SERVER_VERSION`、`SERVER_CMD_IS_SWO_USABLE` 等已知名称）→ 执行并回写结果；未知命令打印 `Unknown command (0x%.2X)...`。
- 客户端响应读取 `sub_28615C`(u32) / `sub_285FF4`(u8) / `sub_286210`(u64) / `sub_285E70`(bytes)；`sub_D8690` 负责解析 Server 推送的异步消息类型：
  - `0` 结束；`1` Info；`2` Warning；`3` Error；`4` Message；`5/6/7` 三类回调（含数据块）；`8` 另一类回调；`9` 版本/欢迎字符串。
- 该协议用于 `JLinkConnServerExe` / `JLinkRemoteServer` / GUI Server 等，和探头直连命令层是两套协议。

### 3.5 辅助服务（非探头命令协议）

dylib 内还包含（默认仅在相应 API/配置启用时）：

- **RTT Telnet 服务**：`TELNET listener socket opened on port %d`，默认在 `SetRTTTelnetPort` 配置端口上转发 RTT 通道。
- **Web 控制面板**：`WEBSRV` 监听本地端口（如 19080 之类由启动参数决定），提供 HTML/JS/CSS、`CGI` 和 SSE；不是 J-Link 探头线协议。
- **J-Link GUI Server 通信**：本地 IPC，用于弹窗/通知。

---

## 4. 命令层帧格式与应答约定

### 4.1 顶层命令包

```
+--------+-------------------------------------+
| opcode | payload ...                         |
| 1 byte | 命令相关的二进制参数/数据            |
+--------+-------------------------------------+
```

- 命令字节直接由命令处理器写入发送缓冲区，无统一 magic/长度/校验头（USB 传输边界或 TCP 帧/命令语法负责边界）。
- 跟踪日志（`sub_163E80`）只保存每包前 32 字节，其记录偏移 44 即 `opcode`；因此可用其反推所有 opcode 与子命令字节位置。

### 4.2 响应形态

1. **固定长度响应**：调用 `NET_WriteRead(req, len, resp, N, 1)`，`resp` 恰好 N 字节（如 `SET_EMU_OPTION` 返回 u32，`GET_SPEEDS` 返回 6 字节）。
2. **状态 + 数据**：常见 `u32 status`（0 成功、负数错误），成功后再发后续字段或由 `NET_Read` 读数据（如 CPU2 子命令）。
3. **长度前缀 + 数据**：
   - `u16 len` + bytes：`CMD_VERSION`、`CMD_PROT_VERSION` 等；
   - `u32 len` + bytes：PCODE/RAWTRACE/CDC/EMUCOM/File I/O 的变长返回。
4. **数据 + 末尾状态**：ReadMem 返回 `[data_len bytes][u32 status]`；SPI 传输返回 `[rx bytes][u32 status]`。
5. **写-only 命令**：`RESET_TRST`、`RESET_TARGET`、`SET_SPEED`、`SET_KS_POWER`、`PERMIT`、`INDICATORS`、`WRITE_CONFIG`、`UPDATE_FIRMWARE(部分阶段)` 只 `NET_Write`，不读响应。

### 4.3 常见内部返回码（32-bit signed）

| 值 | 含义（从调用点/提示文字归纳） |
|---|---|
| `0` | 成功 |
| `0xFFFFFFFF` (-1) | 一般失败 / 通信失败 |
| `0xFFFFFFFE` (-2) | 不支持（能力位未置位） |
| `0xFFFFFFFD` (-3) | 参数非法/特定测量失败（不同 API 复用） |
| `0xFFFFFEFF` (-257) | 超时/通信失败（`NET` 超时常见返回值） |
| `0xFFFFFEF9` (-263) | 固件内部超时/需要拆包（`sub_C5668` 中触发拆分重试） |
| `1` | 部分 API 用 1 表示失败（如 `JLINKARM_ReadMem` 返回 1） |

---

## 5. 顶层命令码大全（0x00–0xFF）

来源：`sub_163E80`（trace 名称表）与命令处理器静态分析。未在 trace 表中出现但代码中实际使用的内部命令标为“未公开/新增”。

| Opcode | trace 名称 | 子命令 / 观察到的请求与响应 | 关键处理器 |
|---:|---|---|---|
| `0x01` | CMD_VERSION | 请求 `[01]`；响应 `[u16 len][ASCII firmware string]`（常见 len=37 或 112） | `sub_C5294` |
| `0x02` | CMD_RESET_TRST | `[02]` 写-only | `sub_B3D84` |
| `0x03` | CMD_RESET_TARGET | `[03]` 写-only | `sub_B3D40` |
| `0x04` | CMD_GET_INFO | trace 中有名称；未找到 9.62.0 主流程直接发送点 | — |
| `0x05` | CMD_SET_SPEED | `[05][u16 kHz]`，写-only；`0xFFFF`=adaptive；trace 将 0 标 AUTO、7999 标 ADAPTIVE | `sub_B409C` |
| `0x06` | CMD_UPDATE_FIRMWARE | 特殊流式协议（见 6.8） | `sub_C6D68`, `sub_C919C` |
| `0x07` | CMD_GET_STATE | `[07]` → 8 字节状态；`sub_B2B1C` 取前 u16 | `sub_B1FDC`, `sub_B2B1C` |
| `0x08` | CMD_SET_KS_POWER | `[08][u8 on/off]` 写-only | `sub_C51D0` |
| `0x09` | CMD_REGISTER | 请求 14 B：`[09][u8 sub(=0x64 register/0x65 unregister)][u32 a3][u32 a4][u16 0][u16 a2]`；响应 ≥76 B + 可选扩展表 | `sub_C678C` |
| `0x0A` | CMD_INDICATORS | `[0A][u16 count][count × 5×u16]` 写-only（LED 状态组） | `sub_C2758` |
| `0x0B` | CMD_PERMIT | `[0B]` 写-only | `sub_B2EF8` |
| `0x0C` | CMD_PCODE | 子命令 0x00..0x15，见 7.1 | `sub_BAA6C` 等 |
| `0x0D` | CMD_PROT_VERSION | `[0D][u32 client_version]` → u32；版本编码 major*10000+minor*100+patch | `sub_AEBE8` 内 |
| `0x0E` | CMD_SET_EMU_OPTION | 17 B：`[0E][u32 option][u32 value][u16 client][...0]` → u32 status | `sub_B3F80` |
| `0x0F` | CMD_HANDLE_BMI | 9 B：`[0F][u32 selector][u32 value]` → 8 B `[u32 status][u32 data]` | `sub_C162C`, `sub_C1748` |
| `0x10` | CMD_HANDLE_GPIO | 子命令 1/2 等（见 6.5） | `sub_B648C`, `sub_B6618`, `sub_B684C`, `sub_CD0BC` 等 |
| `0x11` | CMD_MERGE_COMMANDS | 批量合并多个 C5/EA 命令（见 6.4） | `sub_C465C` |
| `0x12` | CMD_WRITE_CONFIG_EX | 分块配置/位流写：`[12][u8 chunk_bits≤256][ceil(bits/8) bytes]` → 2 B | `sub_CB460` |
| `0x13` | CMD_WRITE_OTS_EX | OTS 扩展写（见 6.8） | `sub_B5CBC` |
| `0x14` | CMD_UPDATE_FIRMWARE_EX | `[14][00][u32 image_len][u32 crc]`（10 B）+ 原始数据分块（≤8192）→ u32 status | `sub_C71F8` |
| `0x15` | CMD_SPI | 子命令 0/1/2/3（见 6.7） | `sub_C5444`, `sub_C1844`, `sub_C1AFC`, `sub_C5668` |
| `0x16` | CMD_HANDLE_OTSX_CONFIGX | 子命令 1/3 等；配置/OTS X 处理 | `sub_C5A3C`, `sub_B50A4`, `sub_B5CBC` |
| `0x17` | CMD_HANDLE_C2 | 子命令 0/1/3/5（Silabs C2 2-wire） | `sub_C1F0C`, `sub_C200C`, `sub_C2110`, `sub_C21A0` |
| `0x18` | *(未公开)* | 子命令 0：`[18 00][u32 4][u32 param]` → u32 + 数据；子命令 1：`[18 01 00 00 00 00]` → u32 | `sub_B2A08`, `sub_B4E94` |
| `0x19` | *(未公开，PIN API)* | 子命令 0：`[19 00 ...]` → u32；1 Override：请求/响应 36 B；2 GetCaps：`[19 02 ...]` → 36 B | `sub_BCAEC`, `sub_BCD60`, `sub_BCC38` |
| `0x1A` | CMD_CORESIGHT | 子命令 0=CONFIG（字节2起：`[u16 0/1][u32 count/len]...`）；0x65=DAP_ACC；响应 4 B 或 8*count | `sub_C242C`, `sub_C220C` |
| `0x1B` | *(未公开)* | `[1B][core][u16 0][u8 0][u32 len][u32 arg][data]` → u32 status + 可选数据 | `sub_C2594` |
| `0x1C` | CMD_GET_PROBE_INFO | 子命令 0x00..0x11，见 7.3 | `sub_C28AC` 等 |
| `0x1D` | *(未公开，FLASHDL)* | 子命令 0..7，见 7.4 | `sub_C6A18`, `sub_C3668`, `sub_C3830`, `sub_C3A78`, `sub_C3B78`, `sub_C3C10`, `sub_C3C6C`, `sub_C3D6C` |
| `0x1E` | CMD_FILE_IO | 子命令 ASCII `d`..`i` 及新 `k`..`q`，见 7.5 | `sub_BEADC` 等 |
| `0x64` | CMD_TRACE_START | 5 B：`[64][81][00 00][80]` → u32 status | `sub_D0788` |
| `0x65` | CMD_TRACE_STOP | `[65]` → 10 B（trace 计数/状态） | `sub_D0830` |
| `0x66` | CMD_TRACE_READ | `[66][u16 count][u16 0]` → 然后 `NET_Read(8*count)` | `sub_D0830` |
| `0xB9` | EMU_CMD_TIF_UART | 子命令 1..4（见 7.9） | `sub_C1154`, `sub_C1254`, `sub_C1400`, `sub_C155C` |
| `0xBA` | CMD_HW_SWD_SET_DIR_OUT | 单字节写-only | `sub_B70B4` |
| `0xBB` | CMD_HW_SWD_SET_DIR_IN | 单字节写-only | `sub_B7160` |
| `0xBC` | CMD_HW_SWD_ENABLE_SWCLK | 单字节写-only | `sub_B720C` |
| `0xBD` | CMD_HW_SWD_DISABLE_SWCLK | 单字节写-only | `sub_B72B8` |
| `0xBE` | CMD_SEND_CONFIG_DATA | `[BE][u8 type][u32 crc]` → 1 B ack；然后 `[u32 len]`+data（≤2048 分块）→ 1 B 状态 | `sub_B46D4` |
| `0xBF` | CMD_GET_CONFIG_DATA_CRC | `[BF][u8 type]` → u32 CRC | `sub_B0D50`, `sub_B46D4` |
| `0xC0` | CMD_GET_SPEEDS | `[C0]` → 6 B `[u32 field0][u16 field1]` | `sub_B28D0` |
| `0xC1` | CMD_GET_HW_INFO | `[C1][u32 mask]` → `4*popcount(mask)` 字节（按 bit 升序） | `sub_B1B68` |
| `0xC2` | CMD_GET_COUNTERS | `[C2][u32 mask]` → `4*popcount(mask)` 字节（未选位保持 0xFF） | `sub_B18C0` |
| `0xC3` | CMD_TEST_NET_SPEED | 10 B：`[C3][u8 dir(100/101)][u32 count][u32 size]`，循环写/读 `size` 字节 | `sub_B4BF0` |
| `0xC4` | CMD_CPU2_SET_CONFIG | 写-only 序列化流：`[C4][core]` + TLV 项 `[len][tag][value]`...`[00]` | `sub_B5F78` |
| `0xC5` | CMD_CPU2_EXEC_CMD | `[C5][core][subcmd][params...]`，见 7.6 | 多个 `sub_B4..B9` |
| `0xC6` | CMD_GET_CPU2_CAPS | `[C6][u8 cpu_arch?][u8 core?]` → u32 caps（由 `sub_B7788` 按能力选择） | `sub_B7788` |
| `0xC7` | CMD_HW_SELECT_IF | `[C7][FF]` 查询支持列表 → u32；`[C7][FE]` 查询当前；`[C7][if]` 选择 → u32 | `sub_B2BA0`, `sub_B3DD4` |
| `0xC8` | CMD_HW_CLOCK | `[C8]` → 1 B | `sub_B6AA8` |
| `0xC9` | CMD_HW_TMS0 | 单字节写-only | `sub_B6D00` |
| `0xCA` | CMD_HW_TMS1 | 单字节写-only | `sub_B7014` |
| `0xCB` | CMD_HW_DATA0 | 单字节写-only | `sub_B6CBC` |
| `0xCC` | CMD_HW_DATA1 | 单字节写-only | `sub_B6FD0` |
| `0xCD` | CMD_HW_JTAG | trace 名称；新发送器使用 CE/CF/D5 | — |
| `0xCE` | CMD_HW_JTAG2 | `[CE][00][u16 bit_count][out_bits][in_bits?]` → TDO bits | `sub_B0570`, `sub_10F0C8` |
| `0xCF` | CMD_HW_JTAG3 | 同 CE，但响应多 1 字节状态（bit0 可选） | `sub_B0570`, `sub_10F0C8` |
| `0xD0` | CMD_HW_RELEASE_RESET_STOP_EX | 头部 11 B + 2×位图：`[D0][u8 len_lo][u8 len_hi][u16 p][u16 p][u16 p][u16 flags][bitsA][bitsB]` → 位图 | `sub_110C90` |
| `0xD1` | CMD_HW_RELEASE_RESET_STOP_TIMED | 同 D0，命令字节 `D1` | `sub_110E34` |
| `0xD2` | CMD_ECODE_DOWNLOAD | 写序列：`[D2]`、`[u16 len]`、`[u32 0]`、`[code len bytes]` | `sub_B0EE8` |
| `0xD3` | CMD_ECODE_EXEC | `[D3]` 写-only | `sub_B10E0` |
| `0xD4` | CMD_GET_MAX_MEM_BLOCK | `[D4]` → u32 | `sub_B2064` |
| `0xD5` | CMD_HW_JTAG_WRITE | 同 CE/CF 布局，但只写不读 TDO（响应 1 B 状态） | `sub_10F0C8` |
| `0xD6` | CMD_HW_JTAG_GET_RESULT | trace 名称；可能用于取延迟结果（9.62 未见独立发送点） | — |
| `0xD7` | CMD_POWERTRACE | 子命令 0..5，见 7.8 | `sub_BD374` 等 |
| `0xD8` | CMD_HW_JTAG_ENABLE_IF | 单字节写-only | `sub_B6D88` |
| `0xD9` | CMD_HW_JTAG_DISABLE_IF | 单字节写-only | `sub_B6E34` |
| `0xDA` | CMD_HW_TCK0 | 单字节写-only | `sub_B6C10` |
| `0xDB` | CMD_HW_TCK1 | 单字节写-only | `sub_B6F24` |
| `0xDC` | CMD_HW_RESET0 | 单字节写-only；`sub_B6B14` 随后轮询 `0x07` 直到复位生效或 200 ms 超时 | `sub_B6B14` |
| `0xDD` | CMD_HW_RESET1 | 单字节写-only | `sub_B6EE0` |
| `0xDE` | CMD_HW_TRST0 | 单字节写-only | `sub_B6D44` |
| `0xDF` | CMD_HW_TRST1 | 单字节写 | `sub_B7058` |
| `0xE0` | CMD_HW_FINE_WRITE_READ | 13 B 头：`[E0][u32 tx_bits][u32 rx_bits][u32 flags][16 B aligned data]`；请求长度 `tx_bits+13`，响应 `rx_bits` B + u32 status | `sub_B7364` |
| `0xE1` | CMD_CDC_EXEC | 子命令 0..4（CDC USB-UART 控制/收发），见 7.10 | `sub_C09AC` 等 |
| `0xE2` | CMD_CDC_SET_HOOK_FUNCS | `[E2][u32 len][data]` → u32 | `sub_C1038` |
| `0xE5` | CMD_GET_CPU2_CAPS_DLL_VERSION | `[E5][u8 arch][u8 core]` → u32（与 C6 同一函数分支） | `sub_B7788` |
| `0xE6` | CMD_READ_OTS | `[E6]` → 256 B OTS 配置区（校验 `0x4543` 等魔数） | `sub_C8B48`, `sub_C8BE0` |
| `0xE7` | CMD_WRITE_OTS | OTS 写协议（见 6.8） | `sub_B5CBC` |
| `0xE8` | CMD_GET_CAPS | `[E8]` → u32 caps（旧式 4 字节能力）；随后 `ED` 取 32 字节扩展能力 | `sub_C452C` |
| `0xE9` | CMD_GET_CPU_CAPS | `[E9][u8 arch][u8 core]` → u32 | `sub_B7788` |
| `0xEA` | CMD_EXEC_CPU_CMD | 旧式 CPU 命令 `[EA][subcmd][00][cpu_arch][core][u16 param_len][params][tail]`，见 7.7 | 多个 `sub_B7..BA` |
| `0xEB` | CMD_SWO | 子命令 `'d'` Start / `'e'` Stop / `'f'` Read / `'n'` GetSpeedinfo，参数为 TLV，见 6.6 | `sub_BD7A0`, `sub_BD8EC`, `sub_BD664`, `sub_BD51C` |
| `0xEC` | CMD_RAWTRACE | 子命令 0..10，见 6.6/7.11 | `sub_BFBC8` 等 |
| `0xED` | CMD_GET_CAPS_EX | `[ED]` → 32 B 扩展能力位图（存入 `ymmword_124F620`） | `sub_C452C` |
| `0xEE` | CMD_EMUCOM | 子命令 0=Read `[EE][00][u32 chan/a1][u32 len/a2]` → u32+data；1=Write `[EE][01]...` + 数据 | `sub_B74EC`, `sub_B763C` |
| `0xEF` | CMD_TEST_NET | trace 名称；未见独立发送点 | — |
| `0xF0` | CMD_GET_HW_VERSION | `[F0]` → u32 硬件版本（解码 Vx.yy） | `sub_AEBE8` 内 |
| `0xF1` | CMD_WRITE_DCC | 头部 15 B + 三段位流 + u32 DCC 数据；响应 1 B 状态 | `sub_B5498` |
| `0xF2` | CMD_READ_CONFIG | `[F2]` → 256 B 配置区 | `sub_C6278` |
| `0xF3` | CMD_WRITE_CONFIG | 旧式 256 B 配置写（后接 CRC/魔数扩展） | `sub_B50A4` |
| `0xF4` | CMD_WRITE_MEM | 内存写（见 6.3），32/64-bit/ARM79 共用 | `sub_B5974` |
| `0xF5` | CMD_READ_MEM | 内存读（见 6.3） | `sub_B3168` |
| `0xF6` | CMD_MEASURE_RTCK_REACT | `[F6]` → 16 B `[u32 status][u64 t?][u32 t?]` | `sub_B2D24` |
| `0xF7` | CMD_WRITE_MEM_ARM79 | 与 F4 共享实现（ARM7/9 变体标志） | `sub_B5974` |
| `0xF8` | CMD_READ_MEM_ARM79 | 与 F5 共享实现 | `sub_B3168` |
| `0xF9` | CMD_RUN_STOP | 9 B：`[F9][u32 a1][u32 a2]` → u32 status | `sub_B3C74` |
| `0xFA` | CMD_READ_DCC | 17 B（头 + 4×u16 参数）→ `u16 count` + `count×u32` 样本 | `sub_B2FB0` |
| `0xFB` | CMD_WRITE_DCC_EX | 头部 16 B + 三段位流 + u32 数据；响应 4 B | `sub_B5704` |
| `0xFC` | CMD_USER | trace 名称；未见独立发送点 | — |
| `0xFD` | CMD_SHORTEN_LIFE | `[FD][u32 param]` → u32 status | `sub_B4A74` |
| `0xFE` | CMD_READ_EMU_MEM | trace 名称；未见独立发送点 | — |
| `0xFF` | CMD_USBTEST | trace 名称；未见独立发送点 | — |

> 说明：trace 表只覆盖 0x01..0xFF 的部分值，`0x18/0x19/0x1B/0x1D` 等是 9.62.0 中实际发送但 trace 名称表未列出的内部/新增命令，表中已按观察到的格式补全。

---

## 6. 关键命令详细格式

### 6.1 版本、状态、能力、选项

#### CMD_VERSION `0x01`

```
请求:  01
响应:  u16 len (LE) + len-字节 ASCII 固件版本串（含结尾 0；9.62 常见 37/112）
```

`sub_C5294` 还检查字符串中是否含 `"compiled "` 及末尾 `BTL` 标记，用于识别 BT L 版本。

#### CMD_PROT_VERSION `0x0D`

```
请求:  0D <u32 client_version>       # 例: 96200 = 9.62.0
响应:  <u32 negotiated/status>
```

`sub_163E80` 对该命令的解析：`major = ver/10000`，`minor = (ver/100)%100`，`suffix` 由 `ver%100` 映射（1..26 -> a..z，>26 -> z+两位数）。9.62.0 发送 `0x000177C8`（96200）。

#### CMD_GET_STATE `0x07`

```
请求:  07
响应:  8 字节；第 0..1 字节为状态字（sub_B2B1C 返回 u16）
```

`sub_B6B14`（RESET0 后轮询）检查响应第 8 字节：`0` 表示复位已生效，`0xFF` 表示未生效并报 `RESET (pin 15) high, but should be low`。

#### CMD_GET_MAX_MEM_BLOCK `0xD4`

```
请求:  D4
响应:  u32 max_block_size
```

#### CMD_GET_SPEEDS `0xC0`

```
请求:  C0
响应:  6 字节: u32 field0 + u16 field1
```

`sub_B28D0` 用它们计算速度列表/最小分频。能力位：caps byte1 bit1（`0x0200`）。

#### CMD_GET_HW_VERSION `0xF0`

```
请求:  F0
响应:  u32 version (major*10000 + minor*100 + patch)
```

例如 `96200` 解码为 `V9.62`。能力位：caps byte0 bit1（`0x02`）。

#### CMD_GET_CAPS `0xE8` / `CMD_GET_CAPS_EX` `0xED`

```
请求:  E8
响应:  u32 caps0（失败则负数）
请求:  ED
响应:  32 字节扩展能力位图（保存在 ymmword_124F620）
```

调用顺序见 `sub_C452C`：先 `E8` 取 4 字节；若返回值高位为负，则再发 `ED` 取 32 字节；能力位图是所有后续命令做能力检查的全局缓存。

#### CMD_GET_CPU_CAPS `0xE9` / `CMD_GET_CPU2_CAPS` `0xC6` / `CMD_GET_CPU2_CAPS_DLL_VERSION` `0xE5`

`sub_B7788` 按能力位选择：
- 有能力位 `caps byte5 & 0x08` -> 发 `0xE5`；
- 否则 `caps byte4 & 0x08` -> 发 `0xC6`；
- 否则 `caps dword0 & 0x00200000` -> 发 `0xE9`；
- 请求均为 `[cmd][u8 arch/cpu_type][u8 core][可选 5 字节 0]`（E5 额外带 7 字节：`u32 96200`），响应 `u32 caps`。

#### CMD_SET_EMU_OPTION `0x0E`

```
请求(17 B): 0E <u32 option> <u32 value> <u16 client/word_23209F4> <5 B 0>
响应:       u32 status
```

能力位：caps byte5 bit6（`0x40`）。

#### CMD_HANDLE_BMI `0x0F`

```
Get: 0F <u32 0> <u32 0>          -> 8 B: u32 status, u32 data
Set: 0F <u32 1> <u32 value>      -> 8 B: u32 status, u32 0
```

能力位：caps byte6 bit2（`0x04`）。

#### CMD_GET_HW_INFO `0xC1` / `CMD_GET_PROBE_INFO` subcmd `0x11`

```
旧路径: C1 <u32 mask>                                   (5 B) -> 4*popcount(mask) B
新路径: 1C 11 <u32 a1> <u32 mask>                       (10 B) -> 4*popcount(mask) B
```

`sub_B1B68`：若 `a1!=0` 且支持能力位 `caps u16 & 0x1000` 且 probe caps bit5 (`0x20`)，优先走 `1C 11`；否则 `a1` 必须为 0，走 `C1`。返回按 mask 置位顺序（bit0..31）每个 4 字节：bit0 返回 word0+word1，bit1 返回 4 字节组合，bit2 返回配置区偏移 `+0x10` 的 u32（需读取过 config）。典型条目为 J-Link 硬件信息（序列号/硬件版本/特性等）。

#### CMD_GET_COUNTERS `0xC2`

```
请求:  C2 <u32 mask>
响应:  4*popcount(mask) B；对每个置位 bit 依次返回一个 u32
```

未置位条目在输出缓冲中预填 `0xFFFFFFFF`。能力位 `caps dword0 & 0x00080000`。

#### CMD_REGISTER `0x09`

请求（14 B）：

```
00: 09
01: u8   subcommand: 0x64 ('d')=Register, 0x65 ('e')=Unregister
02..05:  u32 a3
06..09:  u32 a4
10..11:  u16 0
12..13:  u16 a2
```

响应：至少 76 字节：

```
+0..1:  u16 handle/status（写入 word_23209F4）
+2..3:  u16 NumConInfos (<=16)
+4..5:  u16 EntrySize
+6..7:  u16 TableSize
+8 ...: 连接信息表（每项 EntrySize 字节）
```

若表总长 >68，则再 `NET_Read(len-76)` 补齐；表项字段由 `sub_C678C` 解析（每项含 4×u32 + 2×u8 + u16 + u32 等）。

#### CMD_INDICATORS `0x0A`

```
请求: 0A <u16 count> [count × 10 B: 5 个 u16 (LED/指示灯配置)]
写-only；能力位 caps dword0 bit28 (0x10000000)
```

#### CMD_PERMIT `0x0B` / CMD_SET_KS_POWER `0x08`

```
0B                       (写-only)
08 <u8 power>            (写-only；能力位 caps low16 bit13 = 0x2000)
```

---

### 6.2 配置区 / 固件升级

#### 读配置 CRC `0xBF`

```
请求: BF <u8 type>
响应: u32 crc
```

#### 读配置 `0xF2`

```
请求: F2
响应: 256 字节配置区（旧式）
```

#### 发送配置 `0xBE`（`sub_B46D4`）

1. 可选 `BF <type>` 检查 CRC；
2. 发送 `[BE][type][u32 crc]`（6 B），读 1 B ack；非 0 报错；
3. 发送 `[u32 data_len]`（4 B，`NET_Write` raw）；
4. 分块发送配置数据（每块 ≤2048 B，`NET_Write` raw）；
5. 读 1 B 写结果（0 成功）。

#### 写配置 `0xF3` / 写配置扩展 `0x12` / `0x16`

- `0xF3`：旧式 256 B 配置写（`sub_B50A4` 低能力位路径；后接 CRC/魔数 `IDSEGGER` 用于回读校验）。
- `0x12`：`sub_CB460` 按块写位流：

  ```
  [12][u8 chunk_bits (<=256)][ceil(chunk_bits/8) bytes packed bits] -> 2 B
  ```

  循环处理（总长度由调用方参数给出）。
- `0x16`：`CMD_HANDLE_OTSX_CONFIGX` 子命令 1（`sub_B50A4`）：
  ```
  [16][01][u16 len][u32 crc][config data ...][8 B "IDSEGGER"]
  ```
  子命令 3 由 `sub_B5CBC` 用于 OTS 配置块写入/读回；响应 1 或 4 字节状态。
- 能力检查：caps dword0 的 config 访问位 `0x30`（`sub_B50A4`）；扩展位 caps byte7 bit1 / byte6 bit7 决定走 `12/16` 还是 `F3`。

#### 固件升级 `0x06`（`sub_C6D68`）

```
1) 请求:  06                         -> 1 B ack（必须为 0）
2) 发送长度:
   if len <= 0x8000:  u16 len
   else:              u16 (len >> 14) ; u16 (len | 0xC000)   # 分段传输头
3) 发送镜像数据:
   - 普通: 每块 2048 B（NET_Write raw）
   - 含 "-Link ARM ... V1" 旧镜像: 每块 256 B，块间 sleep 20 ms
4) 读 1 B 结果（0 成功）
```

镜像结尾由 DLL 追加 CRC16（`sub_2795D4`）以及可选版权字符串 `www.segger.com` / `Copyright (c) 2003 - 2012 SEGGER...`。

#### 固件升级扩展 `0x14`（`sub_C71F8`）

```
1) 请求: 14 00 <u32 image_len> <u32 crc32>       (10 B)
2) 发送镜像数据: 每块最多 0x2000 (8192) B，NET_Write raw
3) 读响应: u32 status（>=0 成功）
```

`sub_C919C` 还实现引导程序升级/恢复与重启轮询（CRC 校验、bootloader 激活、等待重新枚举）。

---

### 6.3 内存读写：`0xF4/0xF5/0xF7/0xF8`

`sub_B3168`（读）与 `sub_B5974`（写）同时被 `READ_MEM/WRITE_MEM` 与 `READ_MEM_ARM79/WRITE_MEM_ARM79` 使用。

#### 读内存 `0xF5` / `0xF8`（`sub_B3168`）

每个事务（按能力位/速度动态分块，块大小初始 128/1024/8192 字节，若耗时 <500ms 则每次翻倍直到上限 8192）：

```
请求:
  字节0: opcode = F5 (普通) 或 F8 (ARM79 变体)
  字节1: 子模式:
         - 0x01: 简单地址模式（a2 == 0；无 49 字节上下文）
         - 0x02: 带 49 字节上下文（+可选附加 bytes）
  上下文模式 (字节1=0x02) 时：
         +1..49: 49 B 上下文结构（由调用方提供，含 CPU/目标状态）
         +0x32: u16 context_ext_len? 若大于 0 再读附加数据
  随后:
         <u32 address>
         <u16 chunk_len | (flags & 0x3FFF_0000 的低16?)>  ; 实际写入 u32:
             u16 len, byte2 = flags>>16, byte3 = (flags?)>>24 | len_hi
  然后（若该模式需要）附加数据
响应:
  chunk_len 字节数据 + u32 status（>0x40 块时先读 1 字节状态，见下）
```

精确实现细节：

- 块 ≤ 0x40 时，`NET_WriteRead` 一次读回 `chunk_len+1` 字节：`[u8 status][chunk_len data]`；
- 块 > 0x40 时，先读 1 字节 status，再 `NET_Read(chunk_len)`，最后再 `NET_Read(u32)`、`NET_Read(u32)` 两个尾部 u32（`sub_B3168` 用 `v34/v35` 接收，可能是对齐/回包状态/校验）。
- 每块地址递增 `chunk_len`；flags（`a8`）含访问宽度/大小信息，例如 `a8 & 0x40000000` 表示 8-bit 访问并影响分块大小。

#### 写内存 `0xF4` / `0xF7`（`sub_B5974`）

```
请求:
  字节0: opcode = F4 (普通) 或 F7 (ARM79 变体)
  字节1: 子模式 0x01 (简单) 或 0x02 (49 B 上下文 + 可选附加数据)
  [上下文模式: 49 B 上下文 + 可选扩展]
  u32 address
  u32 (chunk_len | flags...)
  数据: 按 32-bit 对齐补齐后的 chunk_len 字节；小端字节序写到 4 字节对齐处
        （若目标字节序位需要，sub_261B4C 做字节交换）
响应:
  1 字节 status（非 0 失败）
  若 status 非 0，再读 2 个 u32 尾部
```

- 分块大小初始 128/1024/32768（按速度/能力位），耗时 <500ms 时倍增，最大 0x8000。
- 44 字节（`a9`）非空时使用 `F7/F8` 专用头（`v39 = -9/F7`，`v41 = -8/F8`），并包含 `u16 + u32 + u16 + u8` 的 ARM79 描述符；否则 `F4/F5`。
- 写请求直接 `NET_Write`（含数据）后再读 1 字节状态。

---

### 6.4 CPU2 / 旧式 CPU 命令与批量命令

#### `CMD_CPU2_EXEC_CMD 0xC5`

公共头：

```
00: C5
01: core / 连接索引（全局 qword_23209F8 低字节，通常 0）
02: subcommand
03..: 参数
```

能力前提：caps byte4 bit2 (`0x04`) 置位，且需先发送 `0xC4 CPU2_SET_CONFIG` 初始化 CPU 模块（`sub_B5F78`）。

已恢复的子命令：

| byte2 | 名称 | 请求布局 | 响应 |
|---:|---|---|---|
| `0x00` | ReadMem (32-bit) | `[C5][core][00][u32 addr][u32 len|flags]`（11 B） | `len` 字节数据 + `u32 status` |
| `0x01` | WriteMem (32-bit) | `[C5][core][01][u32 addr][u32 len|flags][data len B]` | `u32 status` |
| `0x02` | ReadRegs | TLV 参数/寄存器 ID 列表（见 `sub_C4E10`）：`[C5][core][02][...][u8 ids...][FF]` | 4*n 字节寄存器值 + u32 status |
| `0x03` | WriteRegs | `[C5][core][03]` + 寄存器 ID/值对序列，`FF` 终止（`sub_BA4AC`） | `u32 status` |
| `0x04` | Go | `[C5][core][04][u8 flags]`（`sub_B7C7C`） | `u32 status` |
| `0x05` | Step | `[C5][core][05][00?]`（`sub_B9AF8`） | `u32 status` |
| `0x06` | Halt | `[C5][core][06][00?]`（`sub_B7F44`） | `u32 status` |
| `0x07` | IsHalted | `[C5][core][07][00?]`（`sub_B8184`） | `u32` (1/0 等) |
| `0x08` | Reset | `[C5][core][08][TLV: len/tag/value...][00]`；TLV tag1/2/3 为三个 u32（`sub_B9628`） | `u32 status` |
| `0x09` | Run/stop | `[C5][core][09][TLV tag4/5/6 各 u32][00]`（`sub_B988C`） | `u32 status` |
| `0x0A` | Read terminal | `[C5][core][0A][u32 max]`（7 B，`sub_B947C`） | `u32 len` + `len` 字节终端数据 |
| `0x0B` | Get feature caps | `[C5][core][0B][u8 cap_index]`（4 B，`sub_B7998`） | `u32 caps` |
| `0x0C` | ReadRegsEx | `[C5][core][0C][u8 count][u8 a4][u8 a5][u16 0][count B ids]`（`sub_B8E3C`）；无新能力时退化为旧 `EA 6E` | `u32 count` + `4*count` 字节寄存器值 |
| `0x0D` | DCC | `sub_B83C4` / `sub_B9CD8`：`[C5][core][0D][u16 count][u16 arg][u8 flags][...]` + 数据；方向由模式/字段决定 | `u32 count/status` + 可选数据 |
| `0x0E` | HSS | 变体 byte3=0..3：GetCaps/Start/Stop/Read/Config（`sub_BD9C0`, `sub_BDEE8`, `sub_BDB0C`, `sub_BDCE4`, `sub_BD214`） | 36 B 或 u32+data |
| `0x0F` | RTT control | `[C5][core][0F][rtt_sub 0..6][...]`（见 6.6） | u32 或 u32+data |
| `0x10` | 未命名 | `[C5][core][10][u32 a1][u32 a2]`（`sub_B4454`） | `u32 status` |
| `0x11` | ReadRegs (32-bit 新) | `[C5][core][11][u8 count][u8 1][u8 a4][u8 a5][count×u32 reg_id]`（`sub_B90CC`） | `u32 count` + `4*count` 字节值 |
| `0x12` | WriteRegs (32-bit 新) | `[C5][core][12][u8 count][u8 1][u8 a4][u8 a5][count×u8 id][count×u32 val]`（`sub_BA6E0`） | `u32 status` |
| `0x13` | ReadMem64 | `[C5][core][13][u64 addr][u32 len|flags][u32 0]`（19 B，`sub_B8590`） | `len` B 数据 + `u32 status` |
| `0x14` | WriteMem64 | `[C5][core][14][u64 addr][u32 len|flags][u32 0][data]`（`sub_B9E80`） | `u32 status` |
| `0x15` | 未命名（读取类） | `[C5][core][15][u32 a1]`（7 B，`sub_B458C`） | 8 B：`u32 status` + `u32 value` |

> 注：`0x00/0x01/0x13/0x14` 的 `len|flags` 32-bit 字段：低 16 位为长度，高 16 位为 flags（如访问宽度/字节序）；64-bit 路径在 flags 后额外写 4 字节 0。

##### CPU2 TLV 参数格式

在部分子命令（如 0x08 Reset、0x09 Run/stop、0x0C 辅助）中，参数采用：

```
重复:
  u8  value_len      # 1、2、4、8 等
  u8  tag
  u8  value[value_len]
直到 value_len == 0
```

已确认的 CPU2_SET_CONFIG (`0xC4`) TLV：

```
[C4][core]
  04 07 <u32 dword_124F72C>
  01 08 <u8 word_124F730 byte0>
  01 09 <u8 word_124F730 byte1>
  <len> 0A <config string ...>        # 可选
  00                                  # 结束
```

#### `CMD_CPU2_SET_CONFIG 0xC4`（`sub_B5F78`）

- 先构造上述 TLV 流，通过 `NET_Write` 写入（无响应读取）；
- 若固件返回失败/内存不足，会调用 `0x0E SET_EMU_OPTION(259,0)` 做兼容处理；
- 成功后 DLL 才允许发送 `0xC5` 新式 CPU 命令。

#### 旧式 `CMD_EXEC_CPU_CMD 0xEA`

当 caps byte4 bit2 未置位或回退路径时使用：

```
00: EA
01: subcommand (ASCII / 数值)
02: 00 (保留)
03: u8 cpu_arch (sub_23230() 的返回值)
04: u8 core / 索引 (qword_22AAFE0 低字节)
05..06: u16 param_len          # 由 sub_27A3E8 回填
07..: CPU 模块参数 param_len 字节（由 off_124EA58[62] 回调序列化，格式随 CPU 架构变化）
之后: 子命令固定字段
```

| byte1 | 名称 | 尾部固定字段（在 param 之后） | 响应 |
|---:|---|---|---|
| `0x64` ('d') | ReadMem | `u32 addr` + `u32 (len|flags)` | `len` B + `u32 status` |
| `0x65` ('e') | WriteMem | `u32 addr` + `u32 (len|flags)` + data | `u32 status` |
| `0x6E` ('n') | ReadRegs | 参数/寄存器 ID 列表（`FF` 终止，`sub_C4E10`） | 4*n 值 + status |
| `0x6F` ('o') | WriteRegs | `u8 id + u32 value` 序列 + `FF`（`sub_BA4AC`） | `u32 status` |
| `0x79` ('y') | Go | `u8 flags`（`sub_B7C7C`） | `u32 status` |
| `0x7A` ('z') | Step | 无（`sub_B9AF8`） | `u32 status` |
| `0x7B` ('{') | Halt | 无（`sub_B7F44`） | `u32 status` |
| `0x7C` ('|') | IsHalted | 无（`sub_B8184`） | `u32 status` |
| `0x82` | Reset | TLV tag1/2/3（`sub_B9628`） | `u32 status` |
| `0x83` | Run/stop | TLV tag4/5/6（`sub_B988C`） | `u32 status` |

#### `CMD_MERGE_COMMANDS 0x11`（`sub_C465C`）

用于把多个待执行的读/写内存命令批量合并成一个包，减少往返：

```
可选包头:
  若能力位/模式允许: 11 00 <u8 count?> 00?     (由 sub_C465C 构造)
然后逐个 command：
  每条前置 0x07 分隔字节（部分情况），随后是：
    - C5 00/01 格式: [C5][core][isWrite?][u32 addr][u32 len|flags][data 可选]
    - 或 EA 64/65 格式: [EA][d/e][00][cpu_arch][core][TLV params][u32 addr][u32 len|flags][data]
末尾 + 批量状态响应区（每条的 u32 结果按顺序返回）
```

用途：LLDB/调试器一次提交多个内存访问，探头侧按序执行；实现较复杂，字段依赖于当前能力位（`caps byte4 bit2` 与 `caps byte5 bit4`）。

---

### 6.5 调试接口：JTAG/SWD/CoreSight/GPIO/C2

#### 单字节硬件引脚命令

写-only（1 字节）：

```
02 RESET_TRST      03 RESET_TARGET     08 SET_KS_POWER
BA SWD_SET_DIR_OUT  BB SWD_SET_DIR_IN  BC SWD_ENABLE_SWCLK  BD SWD_DISABLE_SWCLK
C9 TMS0  CA TMS1  CB DATA0  CC DATA1
D8 JTAG_ENABLE_IF  D9 JTAG_DISABLE_IF
DA TCK0  DB TCK1  DC RESET0  DD RESET1  DE TRST0
```

- `DF TRST1` 发送 1 字节并等待 1 字节返回（`sub_B7058`）。
- `C8 HW_CLOCK` 发送 1 字节并读回 1 字节（`sub_B6AA8`）。
- `DC RESET0` 在 `sub_B6B14` 中随后轮询 `07 GET_STATE`，最多 200 ms，检查第 8 字节是否变 0。

#### `C7 HW_SELECT_IF`

```
[C7][FF]        -> u32 supported interface mask / query
[C7][FE]        -> u32 currently selected interface index/bitmask
[C7][iface_id]  -> u32 status (select)
```

能力位：caps dword0 bit17 (`0x00020000`)。`sub_B2BA0` 发送 2 字节、收 4 字节并缓存；`sub_B3DD4` 发送 `[C7][a1]`。

#### `CE/CF HW_JTAG2/3` 与 `D5 HW_JTAG_WRITE`（`sub_B0570`, `sub_10F0C8`）

```
请求:
  00: CE / CF / D5
  01: 00
  02..03: u16 bit_count (本次传输位数)
  04..: 第一段 bitstream (ceil(bit_count/8) 字节，按输出/输入位图)
        第二段 bitstream (同长度)
响应:
  CE: ceil(bit_count/8) 字节 TDO 位图
  CF: ceil(bit_count/8) 字节 TDO 位图 + 1 字节状态
  D5: 1 字节状态
```

- 状态字节含义（`sub_10F0C8`）：`0`=OK；`1`=JTAG 自适应时钟超时；`5`=目标 VCC 失败；`6`=探头内存不足（需减小后续块并重试）；其它=JTAG 通信错误。
- `CE/CF` 选择：`sub_10F0C8` 依据当前运行时间/调用上下文选择 `CF`（带状态）或 `CE`；`B0570` 在缓冲区/能力允许时使用 `CF`（位0=1 表示状态附加）。
- `D5` 是同一帧但不返回 TDO，只返回 1 字节状态。

#### `D0/D1 HW_RELEASE_RESET_STOP_EX / TIMED`（`sub_110C90`, `sub_110E34`）

```
请求:
  00: D0 / D1
  01..02: u16 num_bytes = ceil(bit_count/8)  (内部由 dword_1935524 计算)
  03..04: u16 arg0
  05..06: u16 arg1
  07..08: u16 arg2
  09..10: u16 flags/arg3
  11..: bitstream A (num_bytes)
  之后: bitstream B (num_bytes)
响应:
  num_bytes 字节位图
```

#### `E0 HW_FINE_WRITE_READ`（`sub_B7364`）

```
请求:
  00: E0
  01..04: u32 tx_bits (a2, <=16)
  05..08: u32 rx_bits (a4, <=16)
  09..12: u32 flags (a5)
  13..28: 16 字节对齐数据（前 tx_bits 位有效）
  长度 = tx_bits + 13
响应:
  rx_bits 字节 + u32 status
```

仅用于 `qword_22AAFE0 == 3`（FINE 接口模式）。

#### `1A CORESIGHT`（`sub_C242C`, `sub_C220C`）

```
CONFIG (byte1 = 0):
  [1A][core/0][u16 0][u32 len][ASCII/二进制配置串 ...] -> u32 status
  （用于配置 CoreSight AP/DP 列表或调试脚本）

批量 DAP 访问 / CONFIG 扩展:
  [1A][core/0][01 00][u32 count][count × 20 B descriptor] -> count×8 字节响应
  每个 20B descriptor 字段：
    +0 u32 a; +4 u32 b; +8 u32 c; +12 u32 d;
    +16 u8 regIndex?; +17 u8 flags?; +18 u16 ext?
```

trace 表还定义了 byte1=`0x65` 的 `EMU_CMD_CORESIGHT_CMD_DAP_ACC` 子命令（单次 DAP Access），其发送函数不在 9.62.0 主流程已还原的 198 个 NET 调用者中（可能经上层 API 表间接调用）。

#### `11 HANDLE_GPIO`（`sub_B648C`, `sub_B6618`, `sub_B684C`, `sub_CD*`）

- 子命令 1：`[10][01][00 00]`（或带 1 字节子模式/u32）：
  - `B648C`：4 字节请求 `[10][01][00][00]` → `u32 total_size`，随后 `NET_Read(total_size)`；内容为 N 个 `[ASCII name\0][u8 value]` 条目（每条对应输出数组 36 字节：char[32] + u32）。
  - `CD0BC/CD150/...`：7 字节请求 `[10][01][01][u32 4]` → 2 字节响应，用于单路 GPIO 状态/方向设置变体。
- 子命令 2：
  - `B6618`：`[10][02][u16 count][count × u16 pin]` → `count` 字节；
  - `B684C`：`[10][02][u16 count][count × 2 字节 (a1[i],a2[i])]` → `count` 字节。
- 能力位：caps byte6 bit3 (`0x08`)。

#### `17 HANDLE_C2`（Silabs C2 2-wire，`sub_C1F0C` 等）

仅当当前核心类型 `qword_22AAFE0 == 6` 时使用：

```
子命令 0 (读):
  [17][00][00][u8 max_len][00]  -> (max_len 字节 data) + u32 status
子命令 1 (写):
  [17][01][u8 len][u16 0][len 字节 data] -> u32 status
子命令 3:
  [17][03][01][00][u8 a1] -> u32
子命令 5:
  [17][05][00][01][00] -> 5 字节（首字节值 + 状态）
```

实际子命令字节在请求偏移 1，数据长度/内容随函数参数；用于 EFM8/C8051 系列的 C2 接口。

---

### 6.6 RTT / HSS / DCC / SWO / Trace / PowerTrace

#### RTT（通过 `C5 0F`）

`sub_BE010/BE144/BE270/BE3C4/BE4A4` 的 RTT 子命令（byte3）：

| RTT sub | 请求 | 响应 |
|---:|---|---|
| `0x00` RTT_GET_CAPS | `[C5][core][0F][00]` | `u32 caps`（后续可能追加 4 字节循环读取） |
| `0x01` RTT_START | `[C5][core][0F][01][u32 a1][u32 a2]` | `u32 status` |
| `0x02` RTT_STOP | `[C5][core][0F][02]` | `u32 status` |
| `0x03` RTT_READ | `[C5][core][0F][03][u32 max_len]` | `u32 status/len` + `len` 字节数据 |
| `0x04` RTT_GET_BUF_CNT | (见 trace 名称) | — |
| `0x05` RTT_READ_FIXED_SIZE | — | — |
| `0x06` RTT_START_EX | `[C5][core][0F][06][u32 a1][u32 a2][u32 a3][u64 0][u32 0]` | `u32 status` |

能力位：`CPU caps & 0x10000`（CPU2 0x0B 查询结果）及 probe 层能力。

#### HSS（High-Speed Sampling，通过 `C5 0E`）

| byte3 变体 | 请求 | 响应 |
|---:|---|---|
| `0x00` | `[C5][core][0E][00]` (`sub_BD9C0`) | 36 字节 `[u32 status][32 B caps/desc]` |
| `0x01` | `[C5][core][0E][01][u32 count][count × 16 B desc][u32 a3][u32 a4]` (`sub_BDCE4`) | `u32 status` |
| `0x02` | `[C5][core][0E][02]` (`sub_BDEE8`) | `u32 status` |
| `0x03` | `[C5][core][0E][03][u32 buf_size]` (`sub_BDB0C`) | `u32 len` + `len` 字节数据 |

#### DCC（通过 `C5 0D`）

- `sub_B83C4`（读类）：`[C5][core][0D][u16 count][u16 arg][u32 flags]`（11 B）→ `u32 count` + `4*count` 字节数据（还可能有额外 `u32` 状态）。
- `sub_B9CD8`（写类）：`[C5][core][0D][u16 count][u16 arg][u8 flags][u8 1][u16 4*count]` + `4*count` 字节数据 → `u32 status`。

独立 DCC 命令：

- `0xF1 WRITE_DCC` / `0xFB WRITE_DCC_EX`：见 `B5498/B5704`。请求头为多组 `u16` 位长（`a2,a4,a6,a7,a8,a9,a11`）+ 三段位流（`2*ceil(bits/8)` 字节每段）+ 4×`a11` 字节 DCC 数据；若 `a11>960` 分块发送。`F1` 响应 1 字节，`FB` 响应 4 字节。
- `0xFA READ_DCC`：17 B 请求（`[FA][u16 hdr0][u32 hdr1][u16 0][u16 p0][u16 p1][u16 p2][u16 p3]`）→ `u16 count` + `count × u32`。

#### SWO `0xEB`（`sub_BD7A0/BD8EC/BD664/BD51C`）

- **Start `'d'` = `0x64`**（`BD7A0`）：

  ```
  EB 64
  if len >= 8:  04 01 <u32 a1[1]>
  if len >= 12: 04 02 <u32 a1[2]>
  if a2 != 0:   04 04 <u32 *a2>
  00
  ```
  即 TLV 标签 `u16 0x0104`、`0x0204`、`0x0404`（小端字节 `04 01` 等），后跟 u32，0 结束。

- **Stop `'e'` = `0x65`**（`BD8EC`）：`[EB][65][00]`（3 B）→ u32。
- **Read `'f'` = `0x66`**（`BD664`）：`[EB][66][04 03][u32 max_len][00]` → 8 字节（2×u32）+ `count` 字节数据。
- **GetSpeedinfo `'n'` = `0x6E`**（`BD51C`）：`[EB][6E][04 01][u32?]...00` → `u32 result` + 数据（按 result 长度读取）。
- 能力位：caps dword0 bit23 (`0x00800000`)。

#### RAWTRACE `0xEC`

| 子命令 byte1 | 名称 | 请求 | 响应 |
|---:|---|---|---|
| `0x00` | GetCaps | `[EC][00]` | u32 caps |
| `0x02` | Stop | `[EC][02]` | u32 |
| `0x03` | Read | `[EC][03][u32 max_len]`（6 B） | u32 len + len 字节 |
| `0x04` | GetFreq | `[EC][04]` | u32 freq? |
| `0x06` | LTraceRead | `[EC][06][u32?]` | u32 len + 数据 |
| `0x07` | (新) | `[EC][07]` | u32 |
| `0x08` | (新) | `[EC][08]` | u32 |
| `0x09` | (新) | `[EC][09][u32 count]` | u32 count + count×32 B |
| `0x0A` | (新) | `[EC][0A][u32 count][count×8 B]` | u32 |

（子命令 `0x01` Start、`0x05` LTraceConfig 出现在 trace 名称表，但对应发送函数未在已还原的 NET 调用者中找到独立常量。）

#### POWERTRACE `0xD7`

| 子命令 byte1 | 名称 | 请求 | 响应 |
|---:|---|---|---|
| `0x00` | Start | `[D7][00]` | u32 |
| `0x01` | Stop | `[D7][01]` | u32 |
| `0x02` | Read | `[D7][02][04 04][u32 max_items][00]`（9 B） | u32 status/len + 数据 + u32 |
| `0x03` | Setup | `[D7][03]` + TLV 参数：`04 01 <u32>`, `04 02 <u32>`, `04 03 <u32>`, `04 04 <u32>`, `04 05 <u32>`, `04 06? ...`, `00`（`sub_BD214`） | u32 |
| `0x04` | GetCaps | `[D7][04]` | 8 字节（u32 caps + u32 字段，写入 `a1+4`/`a1+2`） |
| `0x05` | GetChannelCaps | `[D7][05][04 00?][u32 channel]...00`（12 B） | 12 字节（3×u32） |

#### TRACE `0x64/0x65/0x66`

- Start：5 字节 `[64][81][00 00][80]` → u32 status（`sub_D0788`）。
- Stop：`[65]` → 10 字节（`sub_D0830` 解析 `u64/u16` 计数、时钟信息）。
- Read：`[66][u16 count][u16 0]`（5 B）→ `NET_Read(8*count)` 字节（每个样本 8 字节）；按 `dword_19321C4` 时钟/位宽解码。

#### EMUCOM `0xEE`（`sub_B74EC/B763C`）

- 能力位：caps word? `v11[2] & 2` = caps bytes4-5?（`caps byte4?` bit1）；不满足报错 `EMUCOM is not supported`。
- Read：`[EE][00][u32 channel][u32 max_len]`（10 B）→ `u32 len` + `len` 字节。
- Write：`[EE][01][u32 channel][u32 len]`（10 B）→ 随后写 `len` 字节数据 → u32 status。

#### CDC `0xE1/0xE2`

能力位：caps qword bit48 / `0x0001000000000000`（caps byte6 bit0? 根据代码 `(__size[0] & 0x1000000000000LL)`，即 byte6 bit0? 48位=byte6 bit0）。

- `0xE1` 子命令（word 值低字节）：

  | 子命令 | 请求 | 响应 |
  |---:|---|---|
  | 0 | `[E1][00][u32 total_len=a2+4][u32 a2][data a2]`（`sub_C09AC`） | u32 status；另读 u32 len + len 字节 |
  | 1 | `[E1][01][u32 4][u32 a2]`（`sub_C0B14`） | 读 u32 len + 数据；返回 len 或 status |
  | 2 | `[E1][02][u32 4][u32 a1]`（`sub_C0C60`） | 读 u32 len + 数据 |
  | 3 | `[E1][03][u32 4][u32 a1]`（`sub_C0DA8`） | 同上 |
  | 4 | `[E1][04][u32 4][u32 a1]`（`sub_C0EF0`） | 同上 |

  这些对应 `JLINKARM_CDC_SetBaudrate/SetRTSState/Write/Read/...`。

- `0xE2 CDC_SET_HOOK_FUNCS`：`[E2][u32 len][data]` → u32 status。

---

### 6.7 SPI / PIN / FLASHDL / File I/O

#### `0x15 SPI`

- **GetCaps / Setup**（`sub_C5444`，12 字节）：
  ```
  15 00 00 00  00 00 00 00  04 00 00 00     # 观察到的固定参数请求；响应 u32 caps
  ```
- **Transfer**（`sub_C1844`，子命令字节1=1）：

  ```
  00: 15
  01: 01
  02..03: 00 00
  04..07: u32 tx_bytes + 8
  08..11: u32 rx_bytes + 4
  12..15: u32 bit_count (v16)
  16..19: u32 flags (v23 & a4)
  20..: tx data (ceil(tx_bits?/8) bytes)
  响应长度 rx_bytes + 4: rx data + u32 status
  ```
  单次最多按 `4000 * dlow`（内部块参数）分片。
- **TransferEx**（`sub_C1AFC`，子命令 `15 02`）：

  ```
  15 02 00 00
  u32 tx_len + 24
  u32 rx_len + 4
  u32 a3 (bit_count)
  u32 a4..a8 (5 个参数)
  tx data
  响应: rx_len 字节 + 状态 u32
  ```
- **MultiTransfer**（`sub_C5668`，子命令 3，`15 03 00 00`）：批量传输描述符（每个 12 字节：`u8 type(1/2) + ...`），请求总长由描述符生成，响应按描述符返回多段数据 + 每段 u32 状态；支持总超时 4000 ms 限制，超过则拆分/报错 `-263`。

#### `0x19 PIN API`

- 子命令 0（`sub_BCAEC`）：`[19][00][...]` 12 B 请求 → u32 status/caps。
- 子命令 1（`sub_BCD60`，Override）：44 B 请求（`[19][01][u32?][u32 36][u32 target][16 B pattern?][8 B value?][u32][u32]`）→ 36 B；具体结构见 `sub_BCD60` 中 `v14..v20` 布局。
- 子命令 2（`sub_BCC38`，GetCaps）：`[19][02][u32 0][u16 0][u16 0][u32 36]`（12 B）→ 36 B（10 个字段：9×u32 + u32 结果）。
- 能力位：caps? 代码通过 probe info caps 或 caps byte? 检查（BCC38 无直接 caps 检查；BCAEC 检查 `caps byte?`）。

#### `0x1D FLASHDL`（外部 SPI Flash 下载器）

子命令位于 byte1（`0x1D` 的低字值拆分）：

| 子命令 | 函数 | 请求 | 响应 |
|---:|---|---|---|
| 0 | `sub_C6A18` | `[1D][00]`（2 B） | u32 caps |
| 1 | `sub_C3B78` | `[1D][01]`（2 B） | 16 字节 `[u32 status][u64 value]` |
| 2 | `sub_C3C10` | `[1D][02]`（2 B） | u32 |
| 3 | `sub_C3668` | `[1D][03][u32×7 参数][9 字节设置]`（`sub_C3668` 以 u32 数组 a1 的前 7 字段构造） | u32 status |
| 4 | `sub_C3A78` | `[1D][04][u64 addr][u32 len][data len B]` | u32 status |
| 5 | `sub_C3C6C` | `[1D][05][u64 addr][u32 len][data len B]` | u32 status |
| 6 | `sub_C3D6C` | `[1D][06][u64 addr][u32 value]`（14 B） | u32 status |
| 7 | `sub_C3830` | `[1D][07][u32×7][13 字节设置]` | u32 status |

说明：`C3A78`/`C3C6C` 内部先 `sub_261D40` 写 u64 地址，再 `sub_261D30` 写 u32 长度，然后紧跟数据；若总长超过 0x10100 则先写头（`NET_Write`）再单独发送数据。功能上对应 `JLINK_FLASHDL_SPI_Setup/Program/SchedVerifyJob/SchedEraseJob/GetStatus/FreeResources/SetupEx`（由 API 层 wrapper `sub_F81B0/F82A4/F842C/F85B4/F7FD8/F80D4/FAE7C` 调用）。

#### `0x1E FILE_IO`

能力位：caps dword0 bit26 (`0x04000000`)；具体子命令支持由 `sub_BFA28(subcmd_index)` 查询（通过 `1E 69` 读取 probe file I/O caps 位图）。

子命令位于 byte1（ASCII）：

| 子命令 | 名称 | 请求主体 | 响应 |
|---:|---|---|---|
| `0x64` 'd' | Read | `[1E][64][00][u8 nameLen][u8 flags=1][name\0]` + TLV `[04 02][u32 offset]` + `[04 03][u32 len]` + `[00]`；随后每块 ≤0x100000 读回 `len` 字节数据 | 每块 `len` 字节数据 + u32 状态 |
| `0x65` 'e' | Write | `[1E][65]...name` + TLV offset/len + `[00]`，然后 `NET_Write` 原始数据分块 ≤0x100000，再读 u32 状态 | u32 status |
| `0x66` 'f' | GetSize | `[1E][66][00][name]` + 结束 0 | u32 size |
| `0x67` 'g' | Delete | `[1E][67][00][name]` | u32 status |
| `0x68` 'h' | GetList | (trace 名称；见 `1E 69` 类似入口) | 目录项列表 |
| `0x69` 'i' | GetCaps | `[1E][69][00]`（3 B） | u32 caps（负数时继续读 u32 直到 >=0） |
| `0x6B` 'k' | 新命令 | `[1E][6B][00][6×u16]` → u32 | u32 status |
| `0x6D` 'm' | GetFileInfo | `[1E][6D][00][name\0 len u32 + name]`；先读 u32 状态，再按长度读文件名字符串，再读元数据（4+4+2+2+2+2+2+2）=276 B 结构 | 276 B `FILE_INFO` |
| `0x6E` 'n' | GetDirEntries | `[1E][6E][00][u32 nameLen][name]`；先读 u32 count，再循环 count 次读取 `u32 len + name + 后续 20 B`，每次 276 B | count×276 B |
| `0x6F` 'o' | Move/Rename | `[1E][6F][00][u8 srcLen][src bytes][u8 dstLen][dst bytes]`（`sub_BF834`） | u32 status |
| `0x70` 'p' | Format | `[1E][70][00]`（3 B） | u32 status |
| `0x71` 'q' | GetVolumeInfo? | `[1E][71][00]`（3 B） | 8 B（2×u16? 2×u32?） |

- 文件名最大 255 字符；字符串字段以 `len u8` 或 `u32 len` 标记后再写字节；TLV 标签使用 `u16` little-endian（`0x0204`=offset，`0x0304`=length）。
- 读写大文件按 1 MiB 分块；`Read/Write` 前会调用 `sub_137D50/sub_137DA0` 做 NET 超时保护（分别设 20000/60000 ms）。

---

### 6.8 其它重要命令

#### `0xF9 RUN_STOP`

```
请求: F9 <u32 a1> <u32 a2>   (9 B)
响应: u32 status
```

#### `0xF6 MEASURE_RTCK_REACT`

```
请求: F6
响应: 16 B: u32 status + u64/u32 时间字段（sub_B2D24 仅在调用方缓冲区 >=16 时写入）
```

能力位：caps dword0 bit16 (`0x00010000`)。

#### `0xFD SHORTEN_LIFE`

```
请求: FD <u32 param>   (5 B)
响应: u32 status
```

能力位：caps low16 signed <0（bit15）。

#### `0xD2/D3 ECODE`

```
D2: 写序列 [D2] (1B写), [u16 len] (2B写), [u32 0] (4B写), [code len B] (写)
D3: [D3] (1B写)
```

能力位：caps u16 & 0x400（bit10）。

#### `0xEE EMUCOM`

见 6.6。

#### `0xC3 TEST_NET_SPEED`

```
请求头 (10 B): [C3][u8 a1(100=write / 101=read)][u32 count][u32 size]
随后 count 次：
  写方向: NET_Write(size 字节, 填充 0,1,2,... 递增模式? 实为 buffer 初值 0..)
  读方向: NET_Read(size 字节)
```

用于测量 USB/TCP 吞吐，无逐次状态响应（仅依赖传输层错误/超时）。

#### `0xE6/0xE7 OTS`

- `E6 READ_OTS`：`[E6]` → 256 字节 OTS 配置区；检查魔数 `0x4543`（"CE"）相关字段。
- `E7 WRITE_OTS`：`sub_B5CBC` 在 caps 不支持扩展 OTSX 时使用：`[E7][u8 ... config data...]` 写配置后同步回读/校验（见 `sub_B5CBC` 的 `-25` 分支）；扩展时改用 `0x16` 命令。

#### `0x08/0x0A/0x11` 等

见第 5 节表格。

---

## 7. 子命令总览

### 7.1 `0x0C CMD_PCODE`

PCode 允许在探头内执行 J-Link 脚本/编译后的 PCode。观察到子命令：

| byte1 | 函数 | 请求（byte2..） | 响应 |
|---:|---|---|---|
| `0x00` | `sub_BB748` | 无参数（2 B） | u32 caps/status |
| `0x01` | `sub_BB85C` | 无参数（2 B） | u32（缓存值） |
| `0x02` | `sub_BAA6C` | `u32 len` + `len` B 代码 | 20 B（PCode Exec） |
| `0x05` / `0x0B` | `sub_BBB08` | `u32 len` + data（旧/新能力路径） | 8 B（u32 status + u32） |
| `0x06` / `0x0C` | `sub_BC1CC` | Free（旧/新能力位 `0x800`） | 8 B |
| `0x07` | `sub_BC3C0` | `u32 a1` + `u32 a2` | 80 B 状态/寄存器快照 |
| `0x09` | `sub_BC500` | `u32 a1[0..2]` | 写头（NET_Write）+ 读 u32 len + data |
| `0x0A` | `sub_BC6FC` | `u32 a1[0..2]` | 写头 + 读/写数据（`NET_WriteRead`） |
| `0x0D` | `sub_BAB40` | `u32 core` + `u32 len` + data | 20 B |
| `0x0E` | `sub_BC8E4` | 字符串（len+1 含 0） | 12 B（SetEntry） |
| `0x0F` | `sub_BBD64` | `u32 len` + data | u32 |
| `0x10` | `sub_BAD48` | `u32 core` + `u32 a3` + `u32 a4` + data | 20 B |
| `0x11` | `sub_BBF8C` | `u32 a2` + `u32 a3` + data | u32 |
| `0x12` | `sub_BAF98` | `u32 core` + `u32 nameLen` + `u32 count` + name + `count*4` args | u32（ExecBackground） |
| `0x13` | `sub_BB1CC` | `u32 core`（请求总长 16?） | 24 B（GetStateExecBackground） |
| `0x14` | `sub_BB374` | `u64 a1` + `u32 a2` + data | 响应 `a2+4` 字节（末尾 u32 status） |
| `0x15` | `sub_BB560` | `u64 a1` + `u32 a2` + data | u32 |

能力位：caps byte5 bit4 (`0x10`) 表示 PCode 支持；caps byte1? `0x800`/`0x4000` 决定新旧子命令选择。

### 7.2 `0x0F` 等见第 6 节

### 7.3 `0x1C CMD_GET_PROBE_INFO`

子命令位于 byte1：

| byte1 | 名称/函数 | 请求后续 | 响应 |
|---:|---|---|---|
| `0x00` | GET_CAPS (`sub_C2B34`) | 无（`1C 00`） | u32 caps |
| `0x01` | GET_HEAP_INFO (`sub_C28AC`) | 无（`1C 01`） | 12 B 头 + `u32 dataLen` 字节数据 |
| `0x02` | GET_TARGET_IMG_AREA_INFO (`sub_C2C44`) | 无 | 8 B（u32 + u16..） |
| `0x03` | READ_TARGET_IMG_AREA (`sub_C2DC8`) | `u32 addr` + `u32 len` | u32 status +（成功则）`len` 字节 |
| `0x04` | WRITE_TARGET_IMG_AREA (`sub_C2F80`) | `u32 addr?` + `u32 len` + data | u32 status |
| `0x05` | WRITE_MSD_IMG_CHUNK | trace 名称 | — |
| `0x06` | WRITE_MSD_IMG_END | trace 名称 | — |
| `0x07` | 新 (`sub_C32DC`) | `u32 a1` + `u32 a2` + data | u32 status |
| `0x08` | 新 (`sub_C34B4`) | `u32 a1` + `u32 a2` | `a2` 字节数据 + u32 status |
| `0x10` | 新 (`sub_C3158`) | 无 | u32 |
| `0x0F` | 新 (`sub_C4030/C4184`) | 子索引 0: `u32 0`；子索引 1: `u32 1`+`u32 len`+data | u32 len/status + 字符串 |
| `0x11` | GET_HW_INFO (`sub_B1B68`) | `u32 a1` + `u32 mask` | 4*popcount(mask) B |

### 7.4 `0x1D FLASHDL` 见 6.7

### 7.5 `0x1E FILE_IO` 见 6.7

### 7.6 `0xC5 CMD_CPU2_EXEC_CMD` 见 6.4

### 7.7 `0xEA CMD_EXEC_CPU_CMD` 见 6.4

### 7.8 `0xD7 POWERTRACE` 见 6.6

### 7.9 `0xB9 EMU_CMD_TIF_UART`

| byte1 | 函数 | 请求 | 响应 |
|---:|---|---|---|
| `0x01` | `sub_C1154` | `[B9][01][u32 a1][u32 a2]`（10 B） | u32 status |
| `0x02` | `sub_C1254` | `[B9][02][u32 len][data len B]`，按返回值推进偏移并循环发送 | u32 每包进度 |
| `0x03` | `sub_C1400` | `[B9][03][u32 max_len]`，每次最多读 0x2000 字节，循环直到超时/无数据 | u32 实际长度 + data |
| `0x04` | `sub_C155C` | `[B9][04]`（2 B） | u32 |

能力位：caps word? `v9[4] & 0x800`（caps 高字位 0x800，即 caps dword0?；代码按 `_WORD` 索引判断 bit11 of word4 = byte9 bit3 附近，直接按原结构写为 `(word[4] & 0x800)`）。

### 7.10 `0xE1 CMD_CDC_EXEC` 见 6.6

### 7.11 `0xEC CMD_RAWTRACE` 见 6.6

---

## 8. 能力位与跟踪

`cmd 0xE8/0xED` 返回的能力位图是后续几乎所有扩展命令的前置判断。以下为静态分析中 **已确认的位**（byte 编号从 0 开始，bit 为 LSB=0；部分检查来自 `_WORD`/`_DWORD` 索引已换算为字节位）：

| 位置 | 掩码意义 | 对应功能/检查点 |
|---|---|---|
| byte0 bit1 | `0x02` | GET_HW_VERSION (`0xF0`) |
| byte0 bit3 | `0x08` | 自适应时钟（SWD/JTAG adaptive） |
| byte0 bit4 / bit5 | `0x10` / `0x20` | 配置区读取/写入能力（`sub_B50A4`） |
| byte1 bit1 | `0x02` | GET_SPEEDS (`0xC0`) |
| byte1 bit2 | `0x04` | ECODE (`0xD2/D3`) |
| byte1 bit4 | `0x10` | GET_HW_INFO 扩展 (`0x1C 0x11`) |
| byte1 bit7 | `0x80` | SHORTEN_LIFE (`0xFD`) |
| byte2 bit0 | `0x01` | MEASURE_RTCK_REACT (`0xF6`) |
| byte2 bit1 | `0x02` | HW_SELECT_IF (`0xC7`) |
| byte3 bit5 | `0x20` | TEST_NET_SPEED (`0xC3`) |
| byte4 bit2 | `0x04` | CPU2/PCode 新 CPU 命令集（C5 / TLV） |
| byte4 bit7 | `0x80` | SWD SetDirOut/In (`0xBA/BB`) |
| byte5 bit0 | `0x01` | SWD Enable/Disable SWCLK (`0xBC/BD`) |
| byte5 bit1 | `0x02` | HW_JTAG_ENABLE/DISABLE_IF (`0xD8/D9`) |
| byte5 bit2 | `0x04` | HW_TCK0/1 (`0xDA/DB`) |
| byte5 bit6 | `0x40` | SET_EMU_OPTION (`0x0E`) |
| byte6 bit2 | `0x04` | BMI (`0x0F`) |
| byte6 bit3 | `0x08` | GPIO (`0x10`) |
| byte6 bit4? / bit48 | `0x1000000000000` | CDC/UART 扩展（`0xE1/E2`） |
| byte7 bit2? | `0x400`? | GET_PROBE_INFO (`0x18/0x1D` 辅助) |
| byte7 bit6 | `0x40` | CoreSight 扩展 (`0x1A`) |
| byte7 bit1 / byte6 bit7 | `0x02`/`0x80` | 扩展配置/OTSX 路径（`0x12/0x16`） |
| `word4 & 0x800` | — | TIF UART (`0xB9`) |
| `dword0 0x01000000` | `0x01000000` | RAWTRACE/File I/O 相关（见 `sub_BFA28`/`0x1E` 检查） |
| `dword0 0x04000000` | `0x04000000` | File I/O (`0x1E`) |
| `dword0 0x10000000` | `0x10000000` | INDICATORS (`0x0A`) |
| `dword0 0x20000000` | `0x20000000` | TEST_NET_SPEED (`0xC3`) |
| `dword0 0x40000000` | `0x40000000` | RAWTRACE (`0xEC`) |
| `dword0 bit23 (0x00800000)` | — | SWO (`0xEB`) |

> 能力位在不同固件/型号中组合不同；J-Link DLL 中还存在 `GetEmuCapsEx` 的更多位定义（二进制里保留了 `EMULATOR_EmuCapsTbl` 字符串：adaptive clocking、DCC、trace、config area、RTCK、SWO、file I/O、EMUCOM、CPU2、memory/register 操作等）。可以做运行时 `JLINKARM_GetEmuCapsEx(buf,32)` 验证。

### 8.1 独立 CPU/PCode 能力（`0xC6/0xE5/0xE9` 返回值）

`sub_B7998/子_B7C7C/...` 使用的 CPU feature caps 位（来自 `cpu_caps`）：

| 位 | 功能 |
|---:|---|
| `0x1` | CPU2 基本通信/寄存器能力 |
| `0x2` | ReadMem |
| `0x4` | WriteMem |
| `0x8` | Run/Stop 类 |
| `0x10` | ReadTerminal/终端 |
| `0x20` | Go |
| `0x40` | Step |
| `0x80` | Halt |
| `0x100` | IsHalted |
| `0x200` | Reset |
| `0x400` | ReadRegsEx / 运行控制 |
| `0x800` | ReadTerminal (CPU2) |
| `0x1000` | GetFeatureCaps |
| `0x2000` | ReadRegsEx (C5 0C) |
| `0x4000` | DCC |
| `0x8000` | HSS |
| `0x10000` | RTT |
| `0x20000` | 新 CPU2 扩展（含 0x10 子命令） |
| `0x40000` | 0x11 ReadRegs_32 |
| `0x80000` | 0x12 WriteRegs_32 相关 |
| `0x10000`/`0x20000` 等组合 | 见 `sub_B7788` 的缓存位图 |

---

## 9. 逆向证据索引（dylib 虚拟地址）

| 地址 | 函数 | 作用 |
|---|---|---|
| `0x163E80` | `sub_163E80` | 将 trace 记录的 32B 数据解析为命令名/子命令（本文第 5 节主要来源） |
| `0x1638DC` / `0x163B08` | `sub_1638DC` / `sub_163B08` | 创建/完成一次 NET trace 记录（偏移 44 为 cmd） |
| `0x1374FC` | `sub_1374FC` | NET_Read 包装 + USB 锁判断 |
| `0x137648` | `sub_137648` | NET_Write 包装（分块 0xC000） |
| `0x137850` | `sub_137850` | NET_WriteRead 包装 |
| `0x1379B4` | `sub_1379B4` | 解析 host/port/tunnel 字符串，默认 19020 |
| `0x137E10` | `sub_137E10` | 重同步：发 01 并读 2B 长度+版本串 |
| `0x139638` | `sub_139638` | 直连/Tunnel 连接、握手、认证、协议代际选择 |
| `0x13B7F8` | `sub_13B7F8` | 读握手 4B 头+字符串 |
| `0x13B06C` / `0x13B22C` / `0x13B46C` | 旧帧协议 Write/Read/WriteRead |
| `0x13A934` / `0x13AA50` / `0x13AB28` | 新原始流 Write/Read/WriteRead |
| `0x13AC48` / `0x13AE84` / `0x13AF40` | status=2 加密流 Write/Read/WriteRead |
| `0x1A4FF0` | 加密流每 16 字节状态推进 |
| `0x12418F8` / `0x12366B0` | USB / NET 传输 vtable |
| `0x28D9D8` | USB Bulk 打开（IOKit 枚举/管道） |
| `0x28FCF0` | USB CMSIS-DAP 打开/枚举（同类实现） |
| `0x28EE98` / `0x28E258` / `0x28E320` | USB Read/Write/WriteRead |
| `0x28ED8C` | USBBULK_WriteThread |
| `0xC5294` | CMD_VERSION 处理器 |
| `0xB409C` | CMD_SET_SPEED 处理器 |
| `0xC452C` | GET_CAPS (E8/ED) 处理器 |
| `0xB3168` / `0xB5974` | READ_MEM / WRITE_MEM 通用核心 |
| `0xB8590` / `0xB9E80` | CPU2/EA ReadMem / WriteMem 核心 |
| `0xB7C7C` 等 | CPU2 子命令：Go/Step/Halt/IsHalted/Reset/RunStop/ReadTerminal/Regs/DCC/HSS/RTT |
| `0xB5F78` | CMD_CPU2_SET_CONFIG (C4) 构造与发送 |
| `0xC6D68` / `0xC71F8` / `0xC919C` | 固件升级 0x06 / 0x14 / 引导流程 |
| `0x285A80` 等 / `0x14F82C` / `0xD8690` | Connection Server 请求编码/服务端循环/响应解析 |
| `0x233230` / `0x1A4F48` | Tunnel/加密模式密钥派生与初始化 |

---

## 10. 未完全确定/静态分析边界

1. **`0x04 GET_INFO`、`0xEF TEST_NET`、`0xFC USER`、`0xFE READ_EMU_MEM`、`0xFF USBTEST`、`0xD6 HW_JTAG_GET_RESULT`、`0xCD HW_JTAG`**：
   - 在 trace 名称表中存在；但 9.62.0 dylib 的主 NET 调用图中没有找到直接构造这些 opcode 的发送函数（可能通过能力/旧型号分支、间接函数表或仅由其它配套工具使用）。本文保留其名称，不臆造请求布局。
2. **`0x10 GPIO` 子命令 1 的多种请求变体**：`sub_B648C` 与 `sub_CD0BC` 系列使用同一子命令但布局略有差异（是否带 byte2=1/u32 标志）；已给出各函数实际观察到的字节布局，但未在运行时确认哪条分支对应哪个公开 API 枚举。
3. **加密流密钥算法（status==2）**：已确认是 16 字节周期 XOR 流 + 每 16 字节状态推进；`sub_233230` 内部的完整密钥派生（SHA-256 初始化/混合细节）未逐指令翻译，文档只描述调用关系与流加密结构。
4. **Tunnel 注册分支的精确分支条件**：取决于标识串是否以数字/冒号等格式出现（`v25 = first_char - ':'`；`v27 = (auth==0 && ...)`），已给出两类报文常量（`0x55667788` / `0x002710AA`）及后续 TLV 记录，但未给出所有边界组合。
5. **CPU 模块参数（`0xEA` 的 param 区）**：由 `off_124EA58[62]` 回调序列化，具体格式随目标 CPU 架构（Cortex-M/R/A、RISC-V、RX、Xtensa、8051 等）变化；本协议栈把它视为不透明字节块（长度在 offset5 的 u16 中）。
6. **子命令支持/能力位含义**：能力位表为静态代码检查点汇总；完整位名以运行时 `JLINKARM_GetEmuCapsEx` / 固件版本为准。
