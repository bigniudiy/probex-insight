// SPDX-License-Identifier: BSD-3-Clause
//! SEGGER J-Link backend for ARM Cortex-M debug sessions.
//!
//! All normal probe communication (connect, CoreSight/DAP access, memory,
//! registers, reset and debugging) uses the native J-Link wire protocol
//! directly over USB (nusb, vendor ID 0x1366) or TCP (port 19020), without a
//! vendor middleware in the data path.
//!
//! When the selected device exists in SEGGER's built-in device database and
//! the bundled `libjlinkarm` runtime is available, Flash programming and chip
//! erase can hand the probe over temporarily to SEGGER's own Flash download
//! engine for that operation and then restore the direct-protocol session.
//! When that engine or device entry is unavailable, the direct protocol keeps
//! working and Flash uses the project's CMSIS FLM download path.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use libloading::Library;
use serde::Serialize;

const PROBEX_STATUS_OK: u8 = 0x00;
const PROBEX_STATUS_UNSUPPORTED: u8 = 0x01;
const PROBEX_STATUS_INVALID_ARGUMENT: u8 = 0x02;
const PROBEX_STATUS_NOT_CONFIGURED: u8 = 0x0a;

const PROBEX_PROTOCOL_MAJOR: u8 = 2;
const PROBEX_PROTOCOL_MINOR: u8 = 0;
const PROBEX_PAYLOAD_MAX: usize = 8180;
const JLINK_PROFILE_ID: u8 = 7;

const ARM_TUNNEL: u8 = 0x03;
const CONTROL_TUNNEL: u8 = 0x00;

const ARM_OP_PROBE_SWD: u8 = 0x01;
const ARM_OP_TRANSFER_SWD: u8 = 0x02;
const ARM_OP_MEM_READ: u8 = 0x03;
const ARM_OP_MEM_WRITE: u8 = 0x04;
const ARM_OP_NRESET: u8 = 0x05;
const ARM_OP_ATTACH_JTAG: u8 = 0x06;
const ARM_OP_RTT: u8 = 0x08;
const ARM_OP_CORE_REGISTER_BATCH: u8 = 0x09;
const ARM_OP_GET_DFP_CAPS: u8 = 0x0a;
const ARM_OP_EXECUTE_DAP_BATCH: u8 = 0x0b;
const ARM_OP_ATTACH_JTAG_CHAIN: u8 = 0x0c;
const ARM_OP_SWJ_PINS: u8 = 0x0d;
const ARM_OP_NATIVE_DEBUG: u8 = 0x0e;
const ARM_OP_STRICT_DUMP: u8 = 0x0f;

const CONTROL_HELLO: u8 = 0x01;
const CONTROL_ENUM_TUNNELS: u8 = 0x02;
const CONTROL_GET_LIMITS: u8 = 0x05;
const CONTROL_GET_FIRMWARE_INFO: u8 = 0x0b;
const CONTROL_ENUM_DEBUG_TRANSPORTS: u8 = 0x20;
const CONTROL_CONFIGURE: u8 = 0x21;
const CONTROL_STATUS: u8 = 0x22;
const CONTROL_RELEASE: u8 = 0x23;
const CONTROL_ELECTRICAL: u8 = 0x27;
const CONTROL_GET_NATIVE_CAPS: u8 = 0x2a;

const DHCSR: u32 = 0xe000_edf0;
const DCRSR: u32 = 0xe000_edf4;
const DCRDR: u32 = 0xe000_edf8;
const S_REGRDY: u32 = 1 << 16;

const JLINK_SPEEDS_HZ: &[u32] = &[
    100_000, 200_000, 500_000, 1_000_000, 2_000_000, 4_000_000, 8_000_000, 10_000_000, 15_000_000,
    20_000_000,
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JLinkSessionStatus {
    pub session_id: u32,
    pub mode: String,
    pub native_flash: bool,
    pub device: Option<String>,
    pub flash_areas: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JLinkDeviceDesc {
    pub serial_number: String,
    pub product_name: String,
    pub manufacturer_name: String,
    pub firmware_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JLinkInterface {
    Swd,
    Jtag,
}

/// Result of one translated ProbeX request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameResponse {
    pub status: u8,
    pub payload: Vec<u8>,
}

impl FrameResponse {
    fn ok(payload: Vec<u8>) -> Self {
        Self {
            status: PROBEX_STATUS_OK,
            payload,
        }
    }

    fn empty() -> Self {
        Self::ok(Vec::new())
    }

    fn status(status: u8) -> Self {
        Self {
            status,
            payload: Vec::new(),
        }
    }
}

/// Thin transport port used by the direct J-Link protocol and protocol tests.
/// Implementations receive word-aligned, little-endian Cortex-M accesses.
pub trait JLinkPort: Send {
    fn label(&self) -> String;
    fn version(&self) -> String;
    fn open(&mut self) -> Result<(), String>;
    fn close(&mut self);
    fn connect(
        &mut self,
        interface: JLinkInterface,
        clock_hz: u32,
        device_hint: &str,
        core_hint: &str,
    ) -> Result<(), String>;
    fn target_id(&self) -> u32;
    fn read_memory(&mut self, address: u32, length: usize, access: u8) -> Result<Vec<u8>, String>;
    fn write_memory(&mut self, address: u32, data: &[u8], access: u8) -> Result<(), String>;
    fn read_dap_register(&mut self, ap: bool, offset: u8) -> Result<u32, String>;
    fn write_dap_register(&mut self, ap: bool, offset: u8, value: u32) -> Result<(), String>;
    fn set_reset(&mut self, asserted: bool) -> Result<(), String>;

    /// Transport/driver label for diagnostics. Session-level status reports
    /// `direct`; only the optional Flash handover port uses a vendor label.
    #[allow(dead_code)]
    fn driver(&self) -> &'static str {
        "direct"
    }
    fn native_flash(&self) -> bool {
        false
    }
    #[allow(dead_code)]
    fn native_flash_areas(&self) -> Vec<(u32, u32)> {
        Vec::new()
    }
    fn program_native_flash(&mut self, segments: &[(u32, Vec<u8>)]) -> Result<(), String> {
        let _ = segments;
        Err("J-Link 原版 Flash 下载算法不可用".into())
    }
    fn erase_native_flash(&mut self) -> Result<(), String> {
        Err("J-Link 原版 Flash 下载算法不可用".into())
    }
}

// ---------------------------------------------------------------------------
// Direct J-Link wire protocol (no SEGGER SDK, no background service)
// ---------------------------------------------------------------------------

const JLINK_USB_VID: u16 = 0x1366;
const JLINK_TCP_PREFIX: u8 = 0x07;
const JLINK_USB_CHUNK: usize = 2048;
const JLINK_SWD_LINE_RESET_BITS: u16 = 267;
const JLINK_DAP_MEMORY_WORDS_PER_BATCH: usize = 32;

const CMD_VERSION: u8 = 0x01;
const CMD_SET_SPEED: u8 = 0x05;
const CMD_GET_STATE: u8 = 0x07;
const CMD_DAP_BATCH: u8 = 0x1a;
const CMD_SELECT_IF: u8 = 0xc7;
const CMD_SWD_IO: u8 = 0xcf;
const CMD_SET_RESET: u8 = 0xdd;
const CMD_CLR_RESET: u8 = 0xdc;

trait RawTransport: Send {
    fn send(&mut self, data: &[u8]) -> Result<(), String>;
    fn recv(&mut self, out: &mut [u8]) -> Result<usize, String>;
}

struct TcpTransport {
    stream: TcpStream,
}

fn read_exact_stream(stream: &mut TcpStream, out: &mut [u8]) -> Result<(), String> {
    let mut filled = 0;
    while filled < out.len() {
        match stream.read(&mut out[filled..]) {
            Ok(0) => return Err("J-Link 连接已关闭".into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("J-Link 读取失败: {e}")),
        }
    }
    Ok(())
}

impl TcpTransport {
    fn connect(host: &str, port: u16) -> Result<(Self, String, u16), String> {
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("无法解析 J-Link 地址 {host}:{port}: {e}"))?
            .collect();
        let mut connected = None;
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = connected.ok_or_else(|| {
            format!(
                "无法连接 J-Link @ {host}:{port}: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "没有可用地址".into())
            )
        })?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| format!("设置 J-Link 读取超时失败: {e}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| format!("设置 J-Link 写入超时失败: {e}"))?;
        let mut hello = [0u8; 4];
        read_exact_stream(&mut stream, &mut hello)?;
        let status = hello[0];
        if status == 0xfb {
            return Err("J-Link 网络服务器已达到最大连接数".into());
        }
        if status == 0xfe {
            let mut length = [0u8; 4];
            read_exact_stream(&mut stream, &mut length)?;
            let length = u32::from_le_bytes(length) as usize;
            if (1..=0x1f2).contains(&length) {
                let mut message = vec![0u8; length];
                read_exact_stream(&mut stream, &mut message)?;
                let message = String::from_utf8_lossy(&message)
                    .trim_matches('\0')
                    .trim()
                    .to_string();
                return Err(format!(
                    "J-Link 网络服务器握手失败: {message}"
                ));
            }
            return Err("J-Link 网络服务器接收到非法错误响应".into());
        }
        if status == 0x02 {
            return Err(
                "J-Link 网络探头要求加密/认证会话 (status=2)，直连协议当前仅支持未加密会话".into(),
            );
        }
        if status != 0x00 {
            return Err(format!("J-Link 网络握手无效: {}", hex_preview(&hello)));
        }
        let protocol_version = u16::from_le_bytes([hello[1], hello[2]]);
        let mut name = vec![0u8; hello[3] as usize];
        read_exact_stream(&mut stream, &mut name)?;
        let name = String::from_utf8_lossy(&name)
            .trim_matches('\0')
            .trim()
            .to_string();
        let product = name
            .split(" compiled")
            .next()
            .unwrap_or(&name)
            .trim()
            .to_string();
        Ok((Self { stream }, product, protocol_version))
    }
}

impl RawTransport for TcpTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(data)
            .map_err(|e| format!("J-Link 发送失败: {e}"))
    }

    fn recv(&mut self, out: &mut [u8]) -> Result<usize, String> {
        loop {
            match self.stream.read(out) {
                Ok(0) => return Err("J-Link 连接已关闭".into()),
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("J-Link 读取失败: {e}")),
            }
        }
    }
}

struct UsbTransport {
    interface: nusb::Interface,
    out_endpoint: u8,
    in_queue: nusb::transfer::Queue<nusb::transfer::RequestBuffer>,
    pending: Vec<u8>,
}

fn open_usb_transport(serial: u32) -> Result<(UsbTransport, String), String> {
    let devices = nusb::list_devices().map_err(|e| format!("无法枚举 USB 设备: {e}"))?;
    let info = devices
        .into_iter()
        .find(|d| {
            d.vendor_id() == JLINK_USB_VID
                && d.serial_number()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    == Some(u64::from(serial))
        })
        .ok_or_else(|| {
            format!(
                "未找到 J-Link USB 探头 (序列号 {serial})。请确认 USB 已连接，且没有其他 J-Link 程序占用探头。"
            )
        })?;
    let product = info
        .product_string()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "SEGGER J-Link".into());
    let device = info
        .open()
        .map_err(|e| format!("无法打开 J-Link USB 设备: {e}"))?;
    let config = device
        .active_configuration()
        .map_err(|e| format!("无法读取 J-Link USB 配置: {e}"))?;
    // Follow the documented J-Link transport contract first: the native
    // vendor-specific bulk interface is class 0xFF / subclass 0xFF / protocol
    // 0x02. Keep interface 0 as a compatibility fallback for older firmware or
    // probes that expose a different descriptor layout.
    let mut selected = None;
    for require_vendor_interface in [true, false] {
        for iface in config.interfaces() {
            let iface_number = iface.interface_number();
            for alt in iface.alt_settings() {
                let vendor_specific =
                    alt.class() == 0xff && alt.subclass() == 0xff && alt.protocol() == 0x02;
                if require_vendor_interface {
                    if !vendor_specific {
                        continue;
                    }
                } else if iface_number != 0 {
                    continue;
                }
                let mut endpoint_in = None;
                let mut endpoint_out = None;
                for ep in alt.endpoints() {
                    if ep.transfer_type() != nusb::transfer::EndpointType::Bulk {
                        continue;
                    }
                    match ep.direction() {
                        nusb::transfer::Direction::In => {
                            endpoint_in.get_or_insert(ep.address());
                        }
                        nusb::transfer::Direction::Out => {
                            endpoint_out.get_or_insert(ep.address());
                        }
                    }
                }
                if let (Some(in_addr), Some(out_addr)) = (endpoint_in, endpoint_out) {
                    selected = Some((
                        iface_number,
                        alt.alternate_setting(),
                        in_addr,
                        out_addr,
                    ));
                    break;
                }
            }
            if selected.is_some() {
                break;
            }
        }
        if selected.is_some() {
            break;
        }
    }
    let (interface_number, alternate_setting, endpoint_in, endpoint_out) = selected.ok_or(
        "未找到 J-Link USB Bulk 接口（预期接口类 0xFF/0xFF/0x02，且包含 Bulk IN/OUT 端点）",
    )?;
    let interface = device
        .claim_interface(interface_number)
        .map_err(|e| format!("无法占用 J-Link USB 接口（可能被其他 J-Link 程序占用）: {e}"))?;
    if alternate_setting != 0 {
        interface
            .set_alt_setting(alternate_setting)
            .map_err(|e| format!("无法切换 J-Link USB 接口备用设置 {alternate_setting}: {e}"))?;
    }
    let in_queue = interface.bulk_in_queue(endpoint_in);
    Ok((
        UsbTransport {
            interface,
            out_endpoint: endpoint_out,
            in_queue,
            pending: Vec::new(),
        },
        product,
    ))
}

impl RawTransport for UsbTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), String> {
        for chunk in data.chunks(JLINK_USB_CHUNK) {
            let completion = futures_lite::future::block_on(
                self.interface.bulk_out(self.out_endpoint, chunk.to_vec()),
            );
            let sent = completion
                .into_result()
                .map_err(|e| format!("J-Link USB 写入失败: {e}"))?;
            if sent.actual_length() != chunk.len() {
                return Err(format!(
                    "J-Link USB 写入不完整: {}/{} 字节",
                    sent.actual_length(),
                    chunk.len()
                ));
            }
        }
        Ok(())
    }

    fn recv(&mut self, out: &mut [u8]) -> Result<usize, String> {
        if self.pending.is_empty() {
            self.in_queue
                .submit(nusb::transfer::RequestBuffer::new(JLINK_USB_CHUNK));
            let completion = futures_lite::future::block_on(self.in_queue.next_complete());
            let buf = completion
                .into_result()
                .map_err(|e| format!("J-Link USB 读取失败: {e}"))?;
            if buf.is_empty() {
                return Err("J-Link USB 返回空响应".into());
            }
            self.pending.extend_from_slice(&buf);
        }
        let n = self.pending.len().min(out.len());
        out[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

fn hex_preview(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn swd_io_command(bitlen: u16, direction: &[u8], out: &[u8]) -> Vec<u8> {
    debug_assert_eq!(direction.len(), out.len());
    debug_assert_eq!(direction.len(), usize::from(bitlen).div_ceil(8));
    let mut cmd = Vec::with_capacity(5 + direction.len() + out.len());
    cmd.extend_from_slice(&[CMD_SWD_IO, 0x00]);
    cmd.extend_from_slice(&bitlen.to_le_bytes());
    cmd.extend_from_slice(direction);
    cmd.extend_from_slice(out);
    cmd
}

/// 267-bit SWD line-reset / JTAG-to-SWD switch sequence, byte-for-byte the
/// frame used by J-Link firmware (V9.62) during SWD connect.
fn swd_line_reset_command() -> Vec<u8> {
    let mut out = vec![0u8; 34];
    out[..28].copy_from_slice(&[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x9e, 0xe7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xb6, 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0xa5,
    ]);
    let mut direction = vec![0u8; 34];
    direction[..28].fill(0xff);
    direction[32] = 0xe0;
    direction[33] = 0x07;
    swd_io_command(JLINK_SWD_LINE_RESET_BITS, &direction, &out)
}

fn swd_write_command(request: u8, data: u32) -> (Vec<u8>, Vec<u8>) {
    let request_cmd = swd_io_command(13, &[0xff, 0x00], &[request, 0x00]);
    let mut payload = [0u8; 5];
    payload[..4].copy_from_slice(&data.to_le_bytes());
    let data_cmd = swd_io_command(40, &[0xff, 0xff, 0xff, 0xff, 0xff], &payload);
    (request_cmd, data_cmd)
}

fn dap_batch_command(ops: &[(u32, u32, u32, u32, u32)]) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(9 + ops.len() * 20);
    cmd.extend_from_slice(&[CMD_DAP_BATCH, 0x00, 0x01, 0x00]);
    cmd.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for (a, b, c, d, e) in ops {
        cmd.extend_from_slice(&a.to_le_bytes());
        cmd.extend_from_slice(&b.to_le_bytes());
        cmd.extend_from_slice(&c.to_le_bytes());
        cmd.extend_from_slice(&d.to_le_bytes());
        cmd.extend_from_slice(&e.to_le_bytes());
    }
    cmd
}

/// Single CoreSight DP/AP register access through J-Link's DAP batch command.
/// The descriptor flag bytes are `[reg_index, ap, direction, 0]` where
/// `reg_index = offset / 4`, `ap == 0` selects DP and `ap == 1` addresses the
/// AP currently selected by DP SELECT.
fn dap_single_command(ap: bool, reg: u8, value: Option<u32>) -> Vec<u8> {
    let flags = u32::from_le_bytes([
        reg,
        u8::from(ap),
        if value.is_some() { 0x00 } else { 0x01 },
        0x00,
    ]);
    dap_batch_command(&[(value.unwrap_or(0), 0, 0, 0, flags)])
}

/// Fast SWD line-reset + abort + CTRL/STAT power-up batches used by the
/// generic Cortex-M connect path.
const DAP_CONNECT_BATCH_7: &[(u32, u32, u32, u32, u32)] = &[
    (0x1e, 0, 0, 0, 0x0000_0000),
    (0x5000_0000, 0, 0, 0, 0x0000_0001),
    (0, 0, 0, 0, 0x0000_0002),
    (0x5000_0000, 0, 0, 0, 0x0000_0001),
    (0, 0x2000_0000, 0x2000_0000, 0xc8, 0x0001_0001),
    (0, 0, 0, 0, 0x0001_0001),
    (0x1e, 0, 0, 0, 0x0000_0000),
];

const DAP_CONNECT_BATCH_9: &[(u32, u32, u32, u32, u32)] = &[
    (0x5000_0000, 0, 0, 0, 0x0000_0001),
    (0, 0, 0, 0, 0x0000_0002),
    (0x5000_0000, 0, 0, 0, 0x0000_0001),
    (0, 0x2000_0000, 0x2000_0000, 0x32, 0x0001_0001),
    (0x1e, 0, 0, 0, 0x0000_0000),
    (0x1, 0, 0, 0, 0x0000_0002),
    (0, 0, 0, 0, 0x0001_00f0),
    (0, 0, 0, 0, 0x0000_0002),
    (0, 0, 0, 0, 0x0001_00f0),
];

/// 10-byte DAP session "begin" frame the J-Link firmware expects before
/// single-descriptor `0x1a` register/memory operations are accepted.
fn dap_begin_command() -> Vec<u8> {
    vec![
        CMD_DAP_BATCH,
        0x00,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
    ]
}

/// Descriptor flag bytes for an AP TAR write: `[reg=1, ap=1, write, 0]`.
const DAP_FLAGS_WRITE_TAR: u32 = 0x0000_0101;
/// Descriptor flag bytes for an AP DRW write: `[reg=3, ap=1, write, 0]`.
const DAP_FLAGS_WRITE_DRW: u32 = 0x0000_0103;
/// Descriptor flag bytes for an AP DRW read (result): `[reg=3, ap=1, read, 0]`.
const DAP_FLAGS_READ_DRW: u32 = 0x0001_0103;

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn parse_serial_number(serial_number: &str) -> Result<u32, String> {
    let cleaned = serial_number.trim();
    let numeric = cleaned
        .strip_prefix("JLINK-")
        .or_else(|| cleaned.strip_prefix("jlink-"))
        .unwrap_or(cleaned);
    let serial = numeric
        .parse::<u32>()
        .map_err(|_| format!("无效的 J-Link 序列号: {serial_number}"))?;
    if serial == 0 {
        return Err("无效的 J-Link 序列号: 0".into());
    }
    Ok(serial)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JLinkEndpoint {
    Usb(u32),
    Ip { host: String, port: u16 },
}

fn parse_ip_endpoint(value: &str) -> Result<JLinkEndpoint, String> {
    let body = value.trim();
    if body.is_empty() {
        return Err("J-Link IP 地址为空".into());
    }
    let (host, port) = if let Some(bracketed) = body.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or_else(|| format!("无效的 J-Link IPv6 地址: {value}"))?;
        let port = match suffix {
            "" => 19020,
            _ => suffix
                .strip_prefix(':')
                .ok_or_else(|| format!("无效的 J-Link IP 端口: {value}"))?
                .parse::<u16>()
                .map_err(|_| format!("无效的 J-Link IP 端口: {value}"))?,
        };
        (host.to_string(), port)
    } else if body.matches(':').count() == 1 {
        let (host, port) = body
            .rsplit_once(':')
            .ok_or_else(|| format!("无效的 J-Link IP 地址: {value}"))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("无效的 J-Link IP 端口: {value}"))?;
        (host.to_string(), port)
    } else {
        (body.to_string(), 19020)
    };
    if host.trim().is_empty() || port == 0 {
        return Err(format!("无效的 J-Link IP 地址: {value}"));
    }
    Ok(JLinkEndpoint::Ip {
        host: host.trim().to_string(),
        port,
    })
}

fn parse_endpoint(value: &str) -> Result<JLinkEndpoint, String> {
    let trimmed = value.trim();
    if let Some(rest) = trimmed
        .strip_prefix("JLINK-IP:")
        .or_else(|| trimmed.strip_prefix("jlink-ip:"))
        .or_else(|| trimmed.strip_prefix("JLINK-IP@"))
        .or_else(|| trimmed.strip_prefix("jlink-ip@"))
    {
        parse_ip_endpoint(rest)
    } else {
        Ok(JLinkEndpoint::Usb(parse_serial_number(trimmed)?))
    }
}

fn endpoint_serial(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("JLINK-IP:[{host}]:{port}")
    } else {
        format!("JLINK-IP:{host}:{port}")
    }
}

fn configured_ip_endpoints() -> Vec<JLinkEndpoint> {
    let mut endpoints = Vec::new();
    for key in ["PROBEX_JLINK_IP", "PROBEX_JLINK_IPS"] {
        let Ok(value) = std::env::var(key) else {
            continue;
        };
        for item in value.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let endpoint = if item.to_ascii_lowercase().starts_with("jlink-ip") {
                parse_endpoint(item)
            } else {
                parse_ip_endpoint(item)
            };
            if let Ok(endpoint) = endpoint {
                if !endpoints.contains(&endpoint) {
                    endpoints.push(endpoint);
                }
            }
        }
    }
    endpoints
}

/// Enumerate SEGGER J-Link probes directly over USB (VID 0x1366) with nusb,
/// plus any explicitly configured network endpoints (`PROBEX_JLINK_IP` /
/// `PROBEX_JLINK_IPS`). No SEGGER software or shared library is required.
pub fn list_devices() -> Result<Vec<JLinkDeviceDesc>, String> {
    let mut devices = Vec::new();
    let usb_devices = nusb::list_devices().map_err(|e| format!("无法枚举 USB 设备: {e}"))?;
    for info in usb_devices.filter(|d| d.vendor_id() == JLINK_USB_VID) {
        let raw_serial = info.serial_number().unwrap_or("").trim().to_string();
        let Ok(numeric) = raw_serial.parse::<u64>() else {
            continue;
        };
        if numeric == 0 || numeric > u64::from(u32::MAX) {
            continue;
        }
        let product = info
            .product_string()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "SEGGER J-Link".into());
        let manufacturer = info
            .manufacturer_string()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "SEGGER".into());
        devices.push(JLinkDeviceDesc {
            serial_number: format!("JLINK-{numeric}"),
            product_name: product,
            manufacturer_name: manufacturer,
            firmware_version: String::new(),
        });
    }
    for endpoint in configured_ip_endpoints() {
        let JLinkEndpoint::Ip { host, port } = endpoint else {
            continue;
        };
        let serial_number = endpoint_serial(&host, port);
        if devices
            .iter()
            .any(|device| device.serial_number == serial_number)
        {
            continue;
        }
        devices.push(JLinkDeviceDesc {
            serial_number,
            product_name: format!("SEGGER J-Link (IP {host})"),
            manufacturer_name: "SEGGER".into(),
            firmware_version: String::new(),
        });
    }
    Ok(devices)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpProtocol {
    /// V4.10.1+ raw stream with 0x07 command prefix.
    RawV102,
    /// Legacy type 1/2/3 framing with XOR-chain payload encoding.
    FramedV1,
}

fn xor_chain_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = 0xffu8;
    for &byte in data {
        out.push(byte ^ prev);
        prev = byte;
    }
    out
}

fn xor_chain_decode(data: &mut [u8]) {
    let mut prev = 0xffu8;
    for byte in data {
        let encoded = *byte;
        *byte = encoded ^ prev;
        prev = *byte;
    }
}

fn framed_write_frame(cmd: &[u8]) -> Result<Vec<u8>, String> {
    let len = u16::try_from(cmd.len()).map_err(|_| "J-Link 命令长度超出帧协议范围".to_string())?;
    let mut frame = Vec::with_capacity(3 + cmd.len());
    frame.push(0x02);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&xor_chain_encode(cmd));
    Ok(frame)
}

fn framed_read_request(len: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(3);
    frame.push(0x01);
    frame.extend_from_slice(&len.to_le_bytes());
    frame
}

fn framed_write_read_frame(cmd: &[u8], response_len: u16) -> Result<Vec<u8>, String> {
    let len = u16::try_from(cmd.len()).map_err(|_| "J-Link 命令长度超出帧协议范围".to_string())?;
    let mut frame = Vec::with_capacity(5 + cmd.len());
    frame.push(0x03);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&response_len.to_le_bytes());
    frame.extend_from_slice(&xor_chain_encode(cmd));
    Ok(frame)
}

struct RealJLinkPort {
    endpoint: JLinkEndpoint,
    serial: u32,
    device_hint: String,
    core_hint: String,
    transport: Option<Box<dyn RawTransport>>,
    tcp: bool,
    tcp_protocol: TcpProtocol,
    opened: bool,
    connected: bool,
    reset_asserted: bool,
    target_id: u32,
    product: String,
    firmware: String,
    version: String,
}

impl RealJLinkPort {
    fn new(endpoint: JLinkEndpoint, device_hint: &str, core_hint: &str) -> Self {
        let serial = match &endpoint {
            JLinkEndpoint::Usb(serial) => *serial,
            JLinkEndpoint::Ip { .. } => 0,
        };
        let tcp = matches!(endpoint, JLinkEndpoint::Ip { .. });
        Self {
            endpoint,
            serial,
            device_hint: device_hint.trim().to_string(),
            core_hint: core_hint.trim().to_string(),
            transport: None,
            tcp,
            tcp_protocol: TcpProtocol::RawV102,
            opened: false,
            connected: false,
            reset_asserted: false,
            target_id: 0,
            product: String::new(),
            firmware: String::new(),
            version: String::new(),
        }
    }

    fn encode_write_command(&self, cmd: &[u8]) -> Result<Vec<u8>, String> {
        if !self.tcp {
            return Ok(cmd.to_vec());
        }
        match self.tcp_protocol {
            TcpProtocol::RawV102 => {
                let mut frame = Vec::with_capacity(cmd.len() + 1);
                frame.push(JLINK_TCP_PREFIX);
                frame.extend_from_slice(cmd);
                Ok(frame)
            }
            TcpProtocol::FramedV1 => framed_write_frame(cmd),
        }
    }

    fn close_inner(&mut self) {
        if self.opened && self.reset_asserted {
            if let Ok(frame) = self.encode_write_command(&[CMD_CLR_RESET]) {
                if let Some(transport) = self.transport.as_mut() {
                    let _ = transport.send(&frame);
                }
            }
        }
        self.transport = None;
        self.opened = false;
        self.connected = false;
        self.reset_asserted = false;
    }

    fn send_command(&mut self, cmd: &[u8]) -> Result<(), String> {
        let frame = self.encode_write_command(cmd)?;
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| "J-Link 探头尚未打开".to_string())?;
        transport.send(&frame)
    }

    fn read_exact_raw(&mut self, len: usize) -> Result<Vec<u8>, String> {
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| "J-Link 探头尚未打开".to_string())?;
        let mut out = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let n = transport.recv(&mut out[filled..])?;
            if n == 0 {
                return Err("J-Link 返回空数据".into());
            }
            filled += n;
        }
        Ok(out)
    }

    /// Read response bytes that follow a previous command response (for
    /// example the firmware string after CMD_VERSION's u16 length field).
    fn read_followup(&mut self, len: usize) -> Result<Vec<u8>, String> {
        if self.tcp && self.tcp_protocol == TcpProtocol::FramedV1 {
            let response_len =
                u16::try_from(len).map_err(|_| "J-Link 读取长度超出帧协议范围".to_string())?;
            let request = framed_read_request(response_len);
            {
                let transport = self
                    .transport
                    .as_mut()
                    .ok_or_else(|| "J-Link 探头尚未打开".to_string())?;
                transport.send(&request)?;
            }
            let head = self.read_exact_raw(2)?;
            let actual = u16::from_le_bytes([head[0], head[1]]);
            if actual != response_len {
                return Err(format!(
                    "J-Link 帧协议响应长度不匹配: 期望 {response_len}，收到 {actual}"
                ));
            }
            let mut data = self.read_exact_raw(len)?;
            xor_chain_decode(&mut data);
            Ok(data)
        } else {
            self.read_exact_raw(len)
        }
    }

    fn request(&mut self, cmd: &[u8], len: usize) -> Result<Vec<u8>, String> {
        if self.tcp && self.tcp_protocol == TcpProtocol::FramedV1 {
            let response_len =
                u16::try_from(len).map_err(|_| "J-Link 响应长度超出帧协议范围".to_string())?;
            let frame = framed_write_read_frame(cmd, response_len)?;
            {
                let transport = self
                    .transport
                    .as_mut()
                    .ok_or_else(|| "J-Link 探头尚未打开".to_string())?;
                transport.send(&frame)?;
            }
            let head = self.read_exact_raw(2)?;
            let actual = u16::from_le_bytes([head[0], head[1]]);
            if actual != response_len {
                return Err(format!(
                    "J-Link 帧协议响应长度不匹配: 期望 {response_len}，收到 {actual}"
                ));
            }
            let mut data = self.read_exact_raw(len)?;
            xor_chain_decode(&mut data);
            Ok(data)
        } else {
            self.send_command(cmd)?;
            self.read_exact_raw(len)
        }
    }

    fn query_version(&mut self) -> Result<String, String> {
        let head = self.request(&[CMD_VERSION], 2)?;
        let len = u16::from_le_bytes([head[0], head[1]]) as usize;
        let body = self.read_followup(len)?;
        Ok(String::from_utf8_lossy(&body)
            .trim_end_matches('\0')
            .trim()
            .to_string())
    }

    fn dap_read_raw(&mut self, ap: bool, reg: u8) -> Result<(u32, u32), String> {
        let reply = self.request(&dap_single_command(ap, reg, None), 8)?;
        Ok((
            u32::from_le_bytes(reply[0..4].try_into().expect("status")),
            u32::from_le_bytes(reply[4..8].try_into().expect("value")),
        ))
    }

    fn dap_write_raw(&mut self, ap: bool, reg: u8, value: u32) -> Result<u32, String> {
        let reply = self.request(&dap_single_command(ap, reg, Some(value)), 8)?;
        Ok(u32::from_le_bytes(reply[0..4].try_into().expect("status")))
    }
}

impl Drop for RealJLinkPort {
    fn drop(&mut self) {
        self.close_inner();
    }
}

impl JLinkPort for RealJLinkPort {
    fn label(&self) -> String {
        let product = if self.product.is_empty() {
            "J-Link"
        } else {
            &self.product
        };
        match &self.endpoint {
            JLinkEndpoint::Usb(_) => format!("{product} [SN:{}]", self.serial),
            JLinkEndpoint::Ip { host, port } => format!("{product} @ {host}:{port}"),
        }
    }

    fn version(&self) -> String {
        self.version.clone()
    }

    fn open(&mut self) -> Result<(), String> {
        if self.opened {
            return Ok(());
        }
        let (transport, product, tcp_protocol): (Box<dyn RawTransport>, String, TcpProtocol) =
            match &self.endpoint {
                JLinkEndpoint::Usb(serial) => {
                    let (transport, product) = open_usb_transport(*serial)?;
                    (Box::new(transport), product, TcpProtocol::RawV102)
                }
                JLinkEndpoint::Ip { host, port } => {
                    let (transport, product, version) = TcpTransport::connect(host, *port)?;
                    let protocol = if version < 41_001 {
                        TcpProtocol::FramedV1
                    } else {
                        TcpProtocol::RawV102
                    };
                    (Box::new(transport), product, protocol)
                }
            };
        self.transport = Some(transport);
        self.tcp_protocol = tcp_protocol;
        self.product = if product.is_empty() {
            "SEGGER J-Link".into()
        } else {
            product
        };
        match self.query_version() {
            Ok(version) => {
                self.firmware = version.clone();
                self.version = version;
            }
            Err(e) => {
                self.transport = None;
                return Err(format!("J-Link 版本查询失败: {e}"));
            }
        }
        self.opened = true;
        Ok(())
    }

    fn close(&mut self) {
        self.close_inner();
    }

    fn connect(
        &mut self,
        interface: JLinkInterface,
        clock_hz: u32,
        device_hint: &str,
        core_hint: &str,
    ) -> Result<(), String> {
        if !device_hint.trim().is_empty() {
            self.device_hint = device_hint.trim().to_string();
        }
        if !core_hint.trim().is_empty() {
            self.core_hint = core_hint.trim().to_string();
        }
        if self.connected {
            return Ok(());
        }
        if interface == JLinkInterface::Jtag {
            return Err("J-Link 直连协议当前仅支持 SWD 接口".into());
        }
        self.open()?;
        let selected = self.request(&[CMD_SELECT_IF, 0x01], 4)?;
        if selected[0] == 0 {
            return Err("J-Link 不支持 SWD 接口".into());
        }
        let khz = (clock_hz / 1000).clamp(5, 50_000) as u16;
        self.send_command(&[CMD_SET_SPEED, khz as u8, (khz >> 8) as u8])?;
        let _ = self.request(&[CMD_GET_STATE], 8)?;
        let _ = self.request(&dap_begin_command(), 4)?;

        let reset = swd_line_reset_command();
        let _ = self.request(&reset, 35)?;
        let (abort_request, abort_data) = swd_write_command(0x81, 0x1e);
        let ack = self.request(&abort_request, 3)?;
        if ack[2] != 0 {
            return Err(format!("J-Link SWD 写入 ABORT 失败（状态 {}）", ack[2]));
        }
        let _ = self.request(&abort_data, 6)?;
        let (cs_request, cs_data) = swd_write_command(0xa9, 0x5000_0000);
        let ack = self.request(&cs_request, 3)?;
        if ack[2] != 0 {
            return Err(format!("J-Link SWD 写入 CTRL/STAT 失败（状态 {}）", ack[2]));
        }
        let _ = self.request(&cs_data, 6)?;

        let batch7 = dap_batch_command(DAP_CONNECT_BATCH_7);
        let _ = self.request(&batch7, DAP_CONNECT_BATCH_7.len() * 8)?;
        let batch9 = dap_batch_command(DAP_CONNECT_BATCH_9);
        let _ = self.request(&batch9, DAP_CONNECT_BATCH_9.len() * 8)?;

        let (status, dpidr) = self.dap_read_raw(false, 0)?;
        if status != 0 || dpidr == 0 || dpidr == u32::MAX {
            return Err(format!(
                "J-Link 连接目标失败（DPIDR 状态 {status}，值 0x{dpidr:08x}）。请检查目标供电、SWD 接线和接口选择。"
            ));
        }
        self.target_id = dpidr;
        self.connected = true;
        Ok(())
    }

    fn target_id(&self) -> u32 {
        self.target_id
    }

    fn read_memory(&mut self, address: u32, length: usize, access: u8) -> Result<Vec<u8>, String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        match access {
            0 | 1 | 2 | 4 => {}
            _ => return Err("不支持的 J-Link 访问宽度".into()),
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        // Memory is read through the AP's TAR/DRW pair, grouped into `0x1a`
        // batches: [write TAR=addr, read DRW] per 32-bit word.
        let first_word = address & !3;
        let lead = (address - first_word) as usize;
        let end = address
            .checked_add(u32::try_from(length).map_err(|_| "J-Link 长度过大".to_string())?)
            .ok_or_else(|| "J-Link 地址溢出".to_string())?;
        let last_word = (end + 3) & !3;
        let words = ((last_word - first_word) / 4) as usize;
        let mut buffer = Vec::with_capacity(words * 4);
        let mut index = 0usize;
        while index < words {
            let chunk_words = (words - index).min(JLINK_DAP_MEMORY_WORDS_PER_BATCH);
            let mut ops = Vec::with_capacity(chunk_words * 2);
            for word in 0..chunk_words {
                let addr = first_word
                    .checked_add(((index + word) * 4) as u32)
                    .ok_or_else(|| "J-Link 地址溢出".to_string())?;
                ops.push((addr, 0, 0, 0, DAP_FLAGS_WRITE_TAR));
                ops.push((0, 0, 0, 0, DAP_FLAGS_READ_DRW));
            }
            let reply = self.request(&dap_batch_command(&ops), ops.len() * 8)?;
            for word in 0..chunk_words {
                let offset = word * 16;
                let status_tar =
                    u32::from_le_bytes(reply[offset..offset + 4].try_into().expect("TAR status"));
                let status_drw = u32::from_le_bytes(
                    reply[offset + 8..offset + 12]
                        .try_into()
                        .expect("DRW status"),
                );
                if status_tar != 0 || status_drw != 0 {
                    return Err(format!(
                        "J-Link 内存读取失败: 地址 0x{:08x}（状态 {status_tar}/{status_drw}）",
                        first_word + ((index + word) * 4) as u32
                    ));
                }
                buffer.extend_from_slice(&reply[offset + 12..offset + 16]);
            }
            index += chunk_words;
        }
        Ok(buffer[lead..lead + length].to_vec())
    }

    fn write_memory(&mut self, address: u32, data: &[u8], access: u8) -> Result<(), String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        match access {
            0 | 1 | 2 | 4 => {}
            _ => return Err("不支持的 J-Link 访问宽度".into()),
        }
        if data.is_empty() {
            return Ok(());
        }
        let first_word = address & !3;
        let lead = (address - first_word) as usize;
        let end = address
            .checked_add(u32::try_from(data.len()).map_err(|_| "J-Link 长度过大".to_string())?)
            .ok_or_else(|| "J-Link 地址溢出".to_string())?;
        let last_word = (end + 3) & !3;
        let words = ((last_word - first_word) / 4) as usize;
        let mut buffer = vec![0u8; words * 4];
        if lead != 0 || data.len() % 4 != 0 || address != first_word {
            // Preserve bytes outside a partial edge word.
            let existing = self.read_memory(first_word, words * 4, 4)?;
            buffer.copy_from_slice(&existing);
        }
        buffer[lead..lead + data.len()].copy_from_slice(data);
        let mut index = 0usize;
        while index < words {
            let chunk_words = (words - index).min(JLINK_DAP_MEMORY_WORDS_PER_BATCH);
            let mut ops = Vec::with_capacity(chunk_words * 2);
            for word in 0..chunk_words {
                let addr = first_word
                    .checked_add(((index + word) * 4) as u32)
                    .ok_or_else(|| "J-Link 地址溢出".to_string())?;
                let value = u32::from_le_bytes(
                    buffer[(index + word) * 4..(index + word + 1) * 4]
                        .try_into()
                        .expect("word"),
                );
                ops.push((addr, 0, 0, 0, DAP_FLAGS_WRITE_TAR));
                ops.push((value, 0, 0, 0, DAP_FLAGS_WRITE_DRW));
            }
            let reply = self.request(&dap_batch_command(&ops), ops.len() * 8)?;
            for word in 0..chunk_words {
                let offset = word * 16;
                let status_tar =
                    u32::from_le_bytes(reply[offset..offset + 4].try_into().expect("TAR status"));
                let status_drw = u32::from_le_bytes(
                    reply[offset + 8..offset + 12]
                        .try_into()
                        .expect("DRW status"),
                );
                if status_tar != 0 || status_drw != 0 {
                    return Err(format!(
                        "J-Link 内存写入失败: 地址 0x{:08x}（状态 {status_tar}/{status_drw}）",
                        first_word + ((index + word) * 4) as u32
                    ));
                }
            }
            index += chunk_words;
        }
        Ok(())
    }

    fn read_dap_register(&mut self, ap: bool, offset: u8) -> Result<u32, String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        let (status, value) = self.dap_read_raw(ap, offset >> 2)?;
        if status != 0 {
            return Err(format!(
                "J-Link CoreSight 读取失败: {} offset 0x{offset:02x}, 状态 {status}",
                if ap { "AP" } else { "DP" }
            ));
        }
        Ok(value)
    }

    fn write_dap_register(&mut self, ap: bool, offset: u8, value: u32) -> Result<(), String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        let status = self.dap_write_raw(ap, offset >> 2, value)?;
        if status != 0 {
            return Err(format!(
                "J-Link CoreSight 写入失败: {} offset 0x{offset:02x}, 状态 {status}",
                if ap { "AP" } else { "DP" }
            ));
        }
        Ok(())
    }

    fn set_reset(&mut self, asserted: bool) -> Result<(), String> {
        if !self.opened {
            return Err("J-Link 探头尚未打开".into());
        }
        if asserted {
            self.send_command(&[CMD_SET_RESET])?;
        } else {
            self.send_command(&[CMD_CLR_RESET])?;
            let _ = self.request(&[CMD_GET_STATE], 8)?;
        }
        self.reset_asserted = asserted;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SEGGER libjlinkarm runtime backend (bundled with the app)
// ---------------------------------------------------------------------------

static JLINK_RESOURCE_DIR: OnceLock<PathBuf> = OnceLock::new();
static JLINK_LAST_ERROR: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn set_resource_dir(path: PathBuf) {
    let _ = JLINK_RESOURCE_DIR.set(path);
}

fn jlink_note_error(message: *const c_char) {
    if message.is_null() {
        return;
    }
    let text = unsafe { CStr::from_ptr(message) }
        .to_string_lossy()
        .trim()
        .to_string();
    if !text.is_empty() {
        if let Ok(mut slot) = JLINK_LAST_ERROR.lock() {
            *slot = text;
        }
    }
}

unsafe extern "C" fn jlink_log_cb(_message: *const c_char) {}
unsafe extern "C" fn jlink_error_cb(message: *const c_char) {
    jlink_note_error(message);
}

fn clear_jlink_error() {
    if let Ok(mut slot) = JLINK_LAST_ERROR.lock() {
        slot.clear();
    }
}

fn jlink_error_suffix() -> String {
    match JLINK_LAST_ERROR.lock() {
        Ok(slot) if !slot.is_empty() => format!("：{}", slot.trim()),
        _ => String::new(),
    }
}

const JLINK_LIBRARY_NAMES: &[&str] = {
    #[cfg(target_os = "macos")]
    {
        &[
            "libjlinkarm.dylib",
            "libjlinkarm.9.dylib",
            "libjlinkarm.9.62.0.dylib",
        ]
    }
    #[cfg(target_os = "linux")]
    {
        &[
            "libjlinkarm.so",
            "libjlinkarm.so.9",
            "libjlinkarm.so.9.62.0",
        ]
    }
    #[cfg(target_os = "windows")]
    {
        &["JLinkARM.dll"]
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        &[]
    }
};

fn jlink_platform_dirs() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &["macos", "darwin"]
    }
    #[cfg(target_os = "linux")]
    {
        &["linux"]
    }
    #[cfg(target_os = "windows")]
    {
        &["windows", "win"]
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        &[]
    }
}

fn is_jlink_library_file(name: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        return name.starts_with("libjlinkarm") && name.ends_with(".dylib");
    }
    #[cfg(target_os = "linux")]
    {
        return name.starts_with("libjlinkarm.so");
    }
    #[cfg(target_os = "windows")]
    {
        let lower = name.to_ascii_lowercase();
        return lower.starts_with("jlinkarm") && lower.ends_with(".dll");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = name;
        false
    }
}

fn find_jlink_library_in(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    for name in JLINK_LIBRARY_NAMES {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(is_jlink_library_file)
        })
        .collect();
    matches.sort_by(|a, b| {
        let a = a.file_name().and_then(|name| name.to_str()).unwrap_or("");
        let b = b.file_name().and_then(|name| name.to_str()).unwrap_or("");
        b.len().cmp(&a.len()).then_with(|| b.cmp(a))
    });
    matches.into_iter().next()
}

fn find_jlink_library_root(root: &Path) -> Option<PathBuf> {
    if let Some(path) = find_jlink_library_in(root) {
        return Some(path);
    }
    for subdir in jlink_platform_dirs() {
        if let Some(path) = find_jlink_library_in(&root.join(subdir)) {
            return Some(path);
        }
    }
    None
}

fn system_jlink_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/Applications/SEGGER/JLink"));
        if let Ok(entries) = std::fs::read_dir("/Applications/SEGGER") {
            let mut versioned: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("JLink_V"))
                })
                .collect();
            versioned.sort_by(|a, b| b.cmp(a));
            roots.extend(versioned);
        }
        roots.push(PathBuf::from("/usr/local/lib"));
    }
    #[cfg(target_os = "linux")]
    {
        roots.push(PathBuf::from("/opt/SEGGER/JLink"));
        if let Ok(entries) = std::fs::read_dir("/opt/SEGGER") {
            let mut versioned: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("JLink_V"))
                })
                .collect();
            versioned.sort_by(|a, b| b.cmp(a));
            roots.extend(versioned);
        }
        roots.push(PathBuf::from("/usr/lib"));
        roots.push(PathBuf::from("/usr/local/lib"));
    }
    #[cfg(target_os = "windows")]
    {
        for key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(base) = std::env::var(key) {
                roots.push(PathBuf::from(&base).join("SEGGER").join("JLink"));
                if let Ok(entries) = std::fs::read_dir(PathBuf::from(&base).join("SEGGER")) {
                    let mut versioned: Vec<PathBuf> = entries
                        .flatten()
                        .map(|entry| entry.path())
                        .filter(|path| {
                            path.file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.starts_with("JLink_V"))
                        })
                        .collect();
                    versioned.sort_by(|a, b| b.cmp(a));
                    roots.extend(versioned);
                }
            }
        }
    }
    roots
}

fn locate_jlink_library() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("PROBEX_JLINK_LIBRARY") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let mut roots = Vec::new();
    if let Some(dir) = JLINK_RESOURCE_DIR.get() {
        roots.push(dir.join("resources").join("jlink"));
        roots.push(dir.join("jlink"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            roots.push(dir.join("resources").join("jlink"));
            roots.push(dir.join("jlink"));
            if let Some(parent) = dir.parent() {
                roots.push(parent.join("Resources").join("resources").join("jlink"));
                roots.push(parent.join("Resources").join("jlink"));
            }
        }
    }
    roots.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("jlink"),
    );
    roots.extend(system_jlink_roots());
    roots.iter().find_map(|root| find_jlink_library_root(root))
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JLinkFlashArea {
    addr: u32,
    size: u32,
}

#[repr(C)]
struct JLinkDeviceInfo {
    size_of_struct: u32,
    name: *const c_char,
    core_id: u32,
    flash_addr: u32,
    ram_addr: u32,
    endian_mode: c_char,
    flash_size: u32,
    ram_size: u32,
    manufacturer: *const c_char,
    flash_areas: [JLinkFlashArea; 32],
    ram_areas: [JLinkFlashArea; 32],
    core: u32,
}

impl Default for JLinkDeviceInfo {
    fn default() -> Self {
        Self {
            size_of_struct: std::mem::size_of::<Self>() as u32,
            name: std::ptr::null(),
            core_id: 0,
            flash_addr: 0,
            ram_addr: 0,
            endian_mode: 0,
            flash_size: 0,
            ram_size: 0,
            manufacturer: std::ptr::null(),
            flash_areas: [JLinkFlashArea::default(); 32],
            ram_areas: [JLinkFlashArea::default(); 32],
            core: 0,
        }
    }
}

type JLinkLogFn = Option<unsafe extern "C" fn(*const c_char)>;

struct JLinkApi {
    open_ex: unsafe extern "C" fn(JLinkLogFn, JLinkLogFn) -> *const c_char,
    close: unsafe extern "C" fn(),
    select_usb_serial: unsafe extern "C" fn(u32) -> c_int,
    select_ip: unsafe extern "C" fn(*const c_char, c_int) -> c_int,
    get_dll_version: unsafe extern "C" fn() -> c_uint,
    get_firmware_string: unsafe extern "C" fn(*mut c_char, c_int),
    get_product_name: unsafe extern "C" fn(*mut c_char, c_int) -> c_int,
    device_get_index: unsafe extern "C" fn(*const c_char) -> c_int,
    device_get_info: unsafe extern "C" fn(c_int, *mut JLinkDeviceInfo) -> c_int,
    exec_command: unsafe extern "C" fn(*const c_char, *mut c_char, c_int) -> c_int,
    tif_select: unsafe extern "C" fn(c_int) -> c_int,
    set_speed: unsafe extern "C" fn(u32),
    connect: unsafe extern "C" fn() -> c_int,
    is_connected: unsafe extern "C" fn() -> c_int,
    coresight_configure: unsafe extern "C" fn(*const c_char) -> c_int,
    coresight_read: unsafe extern "C" fn(u32, u32, *mut u32) -> c_int,
    coresight_write: unsafe extern "C" fn(u32, u32, u32) -> c_int,
    write_mem: unsafe extern "C" fn(u32, u32, *const c_void) -> c_int,
    read_mem_ex: unsafe extern "C" fn(u32, u32, *mut c_void, u32) -> c_int,
    write_mem_ex: unsafe extern "C" fn(u32, u32, *const c_void, u32) -> c_int,
    begin_download: unsafe extern "C" fn(u32) -> c_int,
    end_download: unsafe extern "C" fn() -> c_int,
    halt: unsafe extern "C" fn() -> c_int,
    set_reset: unsafe extern "C" fn(),
    clr_reset: unsafe extern "C" fn(),
    erase_chip: unsafe extern "C" fn() -> c_int,
}

impl JLinkApi {
    fn load(library: &Library) -> Result<Self, String> {
        unsafe {
            macro_rules! api {
                ($name:literal, $ty:ty) => {{
                    let symbol: libloading::Symbol<'_, $ty> = library
                        .get(concat!($name, "\0").as_bytes())
                        .map_err(|error| format!("J-Link 动态库缺少符号 {}: {error}", $name))?;
                    *symbol
                }};
            }
            Ok(Self {
                open_ex: api!(
                    "JLINKARM_OpenEx",
                    unsafe extern "C" fn(JLinkLogFn, JLinkLogFn) -> *const c_char
                ),
                close: api!("JLINKARM_Close", unsafe extern "C" fn()),
                select_usb_serial: api!(
                    "JLINKARM_EMU_SelectByUSBSN",
                    unsafe extern "C" fn(u32) -> c_int
                ),
                select_ip: api!(
                    "JLINKARM_SelectIP",
                    unsafe extern "C" fn(*const c_char, c_int) -> c_int
                ),
                get_dll_version: api!("JLINKARM_GetDLLVersion", unsafe extern "C" fn() -> c_uint),
                get_firmware_string: api!(
                    "JLINKARM_GetFirmwareString",
                    unsafe extern "C" fn(*mut c_char, c_int)
                ),
                get_product_name: api!(
                    "JLINKARM_EMU_GetProductName",
                    unsafe extern "C" fn(*mut c_char, c_int) -> c_int
                ),
                device_get_index: api!(
                    "JLINKARM_DEVICE_GetIndex",
                    unsafe extern "C" fn(*const c_char) -> c_int
                ),
                device_get_info: api!(
                    "JLINKARM_DEVICE_GetInfo",
                    unsafe extern "C" fn(c_int, *mut JLinkDeviceInfo) -> c_int
                ),
                exec_command: api!(
                    "JLINKARM_ExecCommand",
                    unsafe extern "C" fn(*const c_char, *mut c_char, c_int) -> c_int
                ),
                tif_select: api!("JLINKARM_TIF_Select", unsafe extern "C" fn(c_int) -> c_int),
                set_speed: api!("JLINKARM_SetSpeed", unsafe extern "C" fn(u32)),
                connect: api!("JLINKARM_Connect", unsafe extern "C" fn() -> c_int),
                is_connected: api!("JLINKARM_IsConnected", unsafe extern "C" fn() -> c_int),
                coresight_configure: api!(
                    "JLINKARM_CORESIGHT_Configure",
                    unsafe extern "C" fn(*const c_char) -> c_int
                ),
                coresight_read: api!(
                    "JLINKARM_CORESIGHT_ReadAPDPReg",
                    unsafe extern "C" fn(u32, u32, *mut u32) -> c_int
                ),
                coresight_write: api!(
                    "JLINKARM_CORESIGHT_WriteAPDPReg",
                    unsafe extern "C" fn(u32, u32, u32) -> c_int
                ),
                write_mem: api!(
                    "JLINKARM_WriteMem",
                    unsafe extern "C" fn(u32, u32, *const c_void) -> c_int
                ),
                read_mem_ex: api!(
                    "JLINKARM_ReadMemEx",
                    unsafe extern "C" fn(u32, u32, *mut c_void, u32) -> c_int
                ),
                write_mem_ex: api!(
                    "JLINKARM_WriteMemEx",
                    unsafe extern "C" fn(u32, u32, *const c_void, u32) -> c_int
                ),
                begin_download: api!("JLINKARM_BeginDownload", unsafe extern "C" fn(u32) -> c_int),
                end_download: api!("JLINKARM_EndDownload", unsafe extern "C" fn() -> c_int),
                halt: api!("JLINKARM_Halt", unsafe extern "C" fn() -> c_int),
                set_reset: api!("JLINKARM_SetRESET", unsafe extern "C" fn()),
                clr_reset: api!("JLINKARM_ClrRESET", unsafe extern "C" fn()),
                erase_chip: api!("JLINK_EraseChip", unsafe extern "C" fn() -> c_int),
            })
        }
    }
}

#[derive(Debug, Clone)]
struct NativeFlashInfo {
    device_name: String,
    flash_areas: Vec<(u32, u32)>,
}

/// Resolve the selected device against SEGGER's offline device database without
/// opening a probe. This only determines whether the optional native Flash
/// download engine can be used; all probe I/O still goes through the direct
/// protocol unless a Flash operation explicitly hands the probe over.
fn resolve_native_flash_info(device_hint: &str) -> Result<Option<NativeFlashInfo>, String> {
    let device_hint = device_hint.trim();
    if device_hint.is_empty() {
        return Ok(None);
    }
    let Some(path) = locate_jlink_library() else {
        return Ok(None);
    };
    let library = unsafe { Library::new(&path) }
        .map_err(|error| format!("无法加载 J-Link 动态库 {}: {error}", path.display()))?;
    let api = JLinkApi::load(&library)?;
    let name = CString::new(device_hint).map_err(|_| "无效的 J-Link 器件名".to_string())?;
    let device_index = unsafe { (api.device_get_index)(name.as_ptr()) };
    if device_index <= 0 {
        return Ok(None);
    }
    let mut info = JLinkDeviceInfo::default();
    let info_ok = unsafe { (api.device_get_info)(device_index, &mut info) } == 0;
    let device_name = if info_ok && !info.name.is_null() {
        unsafe { CStr::from_ptr(info.name) }
            .to_string_lossy()
            .trim()
            .to_string()
    } else {
        device_hint.to_string()
    };
    let flash_areas: Vec<(u32, u32)> = if info_ok {
        info.flash_areas
            .iter()
            .filter(|area| area.size > 0)
            .map(|area| (area.addr, area.size))
            .collect()
    } else {
        Vec::new()
    };
    if flash_areas.is_empty() {
        return Ok(None);
    }
    Ok(Some(NativeFlashInfo {
        device_name,
        flash_areas,
    }))
}

fn native_flash_disabled() -> bool {
    ["PROBEX_JLINK_DISABLE_DLL", "PROBEX_JLINK_DISABLE_NATIVE_FLASH"]
        .iter()
        .any(|key| std::env::var(key).ok().as_deref() == Some("1"))
}

fn jlink_access_width(address: u32, length: usize, access: u8) -> u8 {
    match access {
        4 if address % 4 == 0 && length % 4 == 0 => 4,
        2 if address % 2 == 0 && length % 2 == 0 => 2,
        1 => 1,
        _ => 0,
    }
}

fn c_buffer_string(buf: &[c_char]) -> String {
    let end = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..end].iter().map(|&byte| byte as u8).collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

struct SeggerFlashPort {
    endpoint: JLinkEndpoint,
    serial: u32,
    device_hint: String,
    _library: Library,
    api: JLinkApi,
    device_index: c_int,
    device_name: String,
    flash_areas: Vec<(u32, u32)>,
    opened: bool,
    connected: bool,
    reset_asserted: bool,
    target_id: u32,
    product: String,
    version: String,
}

impl SeggerFlashPort {
    fn try_new(
        endpoint: &JLinkEndpoint,
        device_hint: &str,
        _core_hint: &str,
    ) -> Result<Option<Self>, String> {
        let device_hint = device_hint.trim();
        if device_hint.is_empty() {
            return Ok(None);
        }
        let Some(path) = locate_jlink_library() else {
            return Ok(None);
        };
        let library = unsafe { Library::new(&path) }
            .map_err(|error| format!("无法加载 J-Link 动态库 {}: {error}", path.display()))?;
        let api = JLinkApi::load(&library)?;
        let name = CString::new(device_hint).map_err(|_| "无效的 J-Link 器件名".to_string())?;
        let device_index = unsafe { (api.device_get_index)(name.as_ptr()) };
        if device_index <= 0 {
            eprintln!("J-Link: 器件 {device_hint} 不在 SEGGER 器件库，原版 Flash 下载算法不可用");
            return Ok(None);
        }
        let mut info = JLinkDeviceInfo::default();
        let info_ok = unsafe { (api.device_get_info)(device_index, &mut info) } == 0;
        let device_name = if info_ok && !info.name.is_null() {
            unsafe { CStr::from_ptr(info.name) }
                .to_string_lossy()
                .trim()
                .to_string()
        } else {
            device_hint.to_string()
        };
        let flash_areas = if info_ok {
            info.flash_areas
                .iter()
                .filter(|area| area.size > 0)
                .map(|area| (area.addr, area.size))
                .collect()
        } else {
            Vec::new()
        };
        let serial = match endpoint {
            JLinkEndpoint::Usb(serial) => *serial,
            JLinkEndpoint::Ip { .. } => 0,
        };
        Ok(Some(Self {
            endpoint: endpoint.clone(),
            serial,
            device_hint: device_hint.to_string(),
            _library: library,
            api,
            device_index,
            device_name,
            flash_areas,
            opened: false,
            connected: false,
            reset_asserted: false,
            target_id: 0,
            product: String::new(),
            version: String::new(),
        }))
    }

    fn close_inner(&mut self) {
        if self.opened {
            unsafe { (self.api.close)() };
        }
        self.opened = false;
        self.connected = false;
        self.reset_asserted = false;
    }
}

impl Drop for SeggerFlashPort {
    fn drop(&mut self) {
        self.close_inner();
    }
}

impl JLinkPort for SeggerFlashPort {
    fn label(&self) -> String {
        let product = if self.product.is_empty() {
            "J-Link"
        } else {
            &self.product
        };
        match &self.endpoint {
            JLinkEndpoint::Usb(_) => format!("{product} [SN:{}]", self.serial),
            JLinkEndpoint::Ip { host, port } => format!("{product} @ {host}:{port}"),
        }
    }

    fn version(&self) -> String {
        self.version.clone()
    }

    fn open(&mut self) -> Result<(), String> {
        if self.opened {
            return Ok(());
        }
        match &self.endpoint {
            JLinkEndpoint::Usb(serial) => {
                let result = unsafe { (self.api.select_usb_serial)(*serial) };
                if result < 0 {
                    return Err(format!(
                        "未找到 J-Link USB 探头 (序列号 {serial})。请确认 USB 已连接，且没有其他 J-Link 程序占用探头。"
                    ));
                }
            }
            JLinkEndpoint::Ip { host, port } => {
                let host =
                    CString::new(host.as_str()).map_err(|_| "无效的 J-Link 地址".to_string())?;
                let result = unsafe { (self.api.select_ip)(host.as_ptr(), i32::from(*port)) };
                if result == 1 {
                    return Err(format!(
                        "无法连接 J-Link 网络探头 {host_display}:{port}",
                        host_display = host.to_string_lossy()
                    ));
                }
            }
        }
        clear_jlink_error();
        let error = unsafe { (self.api.open_ex)(Some(jlink_log_cb), Some(jlink_error_cb)) };
        if !error.is_null() {
            let message = unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .trim()
                .to_string();
            unsafe { (self.api.close)() };
            return Err(format!("J-Link 打开失败: {message}"));
        }
        let raw_version = unsafe { (self.api.get_dll_version)() };
        if raw_version > 0 {
            self.version = format!(
                "{}.{:02}.{}",
                raw_version / 10000,
                (raw_version / 100) % 100,
                raw_version % 100
            );
        }
        let mut firmware = vec![0 as c_char; 512];
        unsafe { (self.api.get_firmware_string)(firmware.as_mut_ptr(), firmware.len() as c_int) };
        let firmware = c_buffer_string(&firmware);
        let mut product = vec![0 as c_char; 512];
        unsafe { (self.api.get_product_name)(product.as_mut_ptr(), product.len() as c_int) };
        let product = c_buffer_string(&product);
        self.product = if product.is_empty() {
            firmware
                .split(" compiled")
                .next()
                .unwrap_or("SEGGER J-Link")
                .trim()
                .to_string()
        } else {
            product
        };
        self.opened = true;
        Ok(())
    }

    fn close(&mut self) {
        self.close_inner();
    }

    fn connect(
        &mut self,
        interface: JLinkInterface,
        clock_hz: u32,
        device_hint: &str,
        _core_hint: &str,
    ) -> Result<(), String> {
        if !device_hint.trim().is_empty() {
            self.device_hint = device_hint.trim().to_string();
        }
        if self.connected {
            return Ok(());
        }
        if !self.opened {
            self.open()?;
        }
        clear_jlink_error();
        // TIF must be selected before the device command can auto-connect.
        let tif = match interface {
            JLinkInterface::Swd => 1,
            JLinkInterface::Jtag => 0,
        };
        if unsafe { (self.api.tif_select)(tif) } != 0 {
            return Err("J-Link 不支持所选调试接口".into());
        }
        let khz = (clock_hz / 1000).clamp(5, 50_000) as u32;
        unsafe { (self.api.set_speed)(khz) };
        let device_command = format!("Device = {}", self.device_hint);
        let device_command =
            CString::new(device_command).map_err(|_| "无效的 J-Link 器件名".to_string())?;
        let mut error = vec![0 as c_char; 512];
        let code = unsafe {
            (self.api.exec_command)(
                device_command.as_ptr(),
                error.as_mut_ptr(),
                error.len() as c_int,
            )
        };
        let message = c_buffer_string(&error);
        if !message.is_empty() || code < 0 {
            return Err(format!(
                "J-Link 器件选择失败 ({}): {}",
                self.device_name,
                if message.is_empty() {
                    format!("错误码 {code}")
                } else {
                    message
                }
            ));
        }
        if unsafe { (self.api.is_connected)() } <= 0 {
            clear_jlink_error();
            let result = unsafe { (self.api.connect)() };
            if result < 0 {
                return Err(format!(
                    "J-Link 连接目标失败（错误码 {result}）{}",
                    jlink_error_suffix()
                ));
            }
        }
        if unsafe { (self.api.is_connected)() } <= 0 {
            return Err(format!("J-Link 无法连接目标{}", jlink_error_suffix()));
        }
        let empty = b"\0";
        if unsafe { (self.api.coresight_configure)(empty.as_ptr() as *const c_char) } < 0 {
            return Err(format!(
                "J-Link CoreSight 初始化失败{}",
                jlink_error_suffix()
            ));
        }
        let mut dpidr = 0u32;
        let result = unsafe { (self.api.coresight_read)(0, 0, &mut dpidr) };
        if result < 0 {
            return Err(format!(
                "J-Link 读取 DPIDR 失败（错误码 {result}）{}",
                jlink_error_suffix()
            ));
        }
        if dpidr == 0 || dpidr == u32::MAX {
            return Err(format!(
                "J-Link 连接目标失败（DPIDR=0x{dpidr:08x}）。请检查目标供电、SWD 接线和器件选择。"
            ));
        }
        self.target_id = dpidr;
        self.connected = true;
        Ok(())
    }

    fn target_id(&self) -> u32 {
        self.target_id
    }

    fn read_memory(&mut self, address: u32, length: usize, access: u8) -> Result<Vec<u8>, String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        match access {
            0 | 1 | 2 | 4 => {}
            _ => return Err("不支持的 J-Link 访问宽度".into()),
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let length_u32 = u32::try_from(length).map_err(|_| "J-Link 长度过大".to_string())?;
        address
            .checked_add(length_u32)
            .ok_or_else(|| "J-Link 地址溢出".to_string())?;
        let width = jlink_access_width(address, length, access);
        let mut out = vec![0u8; length];
        let mut offset = 0usize;
        while offset < length {
            let chunk = (length - offset).min(64 * 1024);
            let chunk_address = address.wrapping_add(offset as u32);
            let result = unsafe {
                (self.api.read_mem_ex)(
                    chunk_address,
                    chunk as u32,
                    out[offset..].as_mut_ptr() as *mut c_void,
                    u32::from(width),
                )
            };
            if result < 0 {
                return Err(format!(
                    "J-Link 内存读取失败: 地址 0x{chunk_address:08x}（错误码 {result}）{}",
                    jlink_error_suffix()
                ));
            }
            if result == 0 {
                return Err(format!(
                    "J-Link 内存读取返回空数据: 地址 0x{chunk_address:08x}（宽度 {width} 字节，长度 {chunk}）"
                ));
            }
            let count = result as usize;
            let full_units = if width == 0 {
                count == chunk
            } else {
                count == chunk || count.saturating_mul(usize::from(width)) == chunk
            };
            if !full_units {
                return Err(format!(
                    "J-Link 内存读取返回长度异常: 地址 0x{chunk_address:08x}，请求 {chunk} 字节，返回 {count}（宽度 {width}）"
                ));
            }
            offset += chunk;
        }
        Ok(out)
    }

    fn write_memory(&mut self, address: u32, data: &[u8], access: u8) -> Result<(), String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        match access {
            0 | 1 | 2 | 4 => {}
            _ => return Err("不支持的 J-Link 访问宽度".into()),
        }
        if data.is_empty() {
            return Ok(());
        }
        let length = u32::try_from(data.len()).map_err(|_| "J-Link 长度过大".to_string())?;
        address
            .checked_add(length)
            .ok_or_else(|| "J-Link 地址溢出".to_string())?;
        let width = jlink_access_width(address, data.len(), access);
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk = (data.len() - offset).min(64 * 1024);
            let chunk_address = address.wrapping_add(offset as u32);
            let result = unsafe {
                (self.api.write_mem_ex)(
                    chunk_address,
                    chunk as u32,
                    data[offset..].as_ptr() as *const c_void,
                    u32::from(width),
                )
            };
            if result < 0 {
                return Err(format!(
                    "J-Link 内存写入失败: 地址 0x{chunk_address:08x}（错误码 {result}）{}",
                    jlink_error_suffix()
                ));
            }
            if result == 0 {
                return Err(format!(
                    "J-Link 内存写入返回 0 字节: 地址 0x{chunk_address:08x}（宽度 {width} 字节，长度 {chunk}）"
                ));
            }
            let count = result as usize;
            let full_units = if width == 0 {
                count == chunk
            } else {
                count == chunk || count.saturating_mul(usize::from(width)) == chunk
            };
            if !full_units {
                return Err(format!(
                    "J-Link 内存写入返回长度异常: 地址 0x{chunk_address:08x}，请求 {chunk} 字节，返回 {count}（宽度 {width}）"
                ));
            }
            offset += chunk;
        }
        Ok(())
    }

    fn read_dap_register(&mut self, ap: bool, offset: u8) -> Result<u32, String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        let mut data = 0u32;
        let result =
            unsafe { (self.api.coresight_read)(u32::from(offset >> 2), u32::from(ap), &mut data) };
        if result < 0 {
            return Err(format!(
                "J-Link CoreSight 读取失败: {} offset 0x{offset:02x}（错误码 {result}）{}",
                if ap { "AP" } else { "DP" },
                jlink_error_suffix()
            ));
        }
        Ok(data)
    }

    fn write_dap_register(&mut self, ap: bool, offset: u8, value: u32) -> Result<(), String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        let result =
            unsafe { (self.api.coresight_write)(u32::from(offset >> 2), u32::from(ap), value) };
        if result < 0 {
            return Err(format!(
                "J-Link CoreSight 写入失败: {} offset 0x{offset:02x}（错误码 {result}）{}",
                if ap { "AP" } else { "DP" },
                jlink_error_suffix()
            ));
        }
        Ok(())
    }

    fn set_reset(&mut self, asserted: bool) -> Result<(), String> {
        if !self.opened {
            return Err("J-Link 探头尚未打开".into());
        }
        if asserted {
            unsafe { (self.api.set_reset)() };
        } else {
            unsafe { (self.api.clr_reset)() };
        }
        self.reset_asserted = asserted;
        Ok(())
    }

    fn driver(&self) -> &'static str {
        "segger-native-flash"
    }

    fn native_flash(&self) -> bool {
        self.device_index > 0 && !self.flash_areas.is_empty()
    }

    fn native_flash_areas(&self) -> Vec<(u32, u32)> {
        self.flash_areas.clone()
    }

    fn program_native_flash(&mut self, segments: &[(u32, Vec<u8>)]) -> Result<(), String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        if !self.native_flash() {
            return Err("SEGGER 原版 Flash 引擎未为该器件提供 Flash 下载区域".into());
        }
        clear_jlink_error();
        let _ = unsafe { (self.api.halt)() };
        let _ = unsafe { (self.api.begin_download)(0) };
        let mut failure = None;
        for (address, data) in segments {
            if data.is_empty() {
                continue;
            }
            let length = u32::try_from(data.len()).map_err(|_| "Flash 镜像段过大".to_string())?;
            let written =
                unsafe { (self.api.write_mem)(*address, length, data.as_ptr() as *const c_void) };
            if written < 0 {
                failure = Some(format!(
                    "J-Link Flash 下载失败: 地址 0x{address:08x}（错误码 {written}）{}",
                    jlink_error_suffix()
                ));
                break;
            }
            if written as u32 != length {
                failure = Some(format!(
                    "J-Link Flash 写入不完整: 地址 0x{address:08x}，{written}/{length} 字节"
                ));
                break;
            }
        }
        let ended = unsafe { (self.api.end_download)() };
        if failure.is_none() && ended < 0 {
            failure = Some(format!(
                "J-Link Flash 下载结束失败（错误码 {ended}）{}",
                jlink_error_suffix()
            ));
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(())
    }

    fn erase_native_flash(&mut self) -> Result<(), String> {
        if !self.connected {
            return Err("J-Link 目标尚未连接".into());
        }
        if !self.native_flash() {
            return Err("SEGGER 原版 Flash 引擎未为该器件提供 Flash 下载区域".into());
        }
        clear_jlink_error();
        let _ = unsafe { (self.api.halt)() };
        let result = unsafe { (self.api.erase_chip)() };
        if result < 0 {
            return Err(format!(
                "J-Link 整片擦除失败（错误码 {result}）{}",
                jlink_error_suffix()
            ));
        }
        Ok(())
    }
}

/// A J-Link ProbeX-protocol adapter. All probe access is serialized by its owner.
///
/// Debug/control traffic always uses the direct J-Link wire protocol. Native
/// SEGGER Flash programming is an optional operation that temporarily hands the
/// probe over to the vendor engine and then restores this direct session.
pub struct JLinkSession {
    port: Box<dyn JLinkPort>,
    endpoint: JLinkEndpoint,
    device_hint: String,
    core_hint: String,
    version: String,
    dpidr: u32,
    connected_interface: Option<JLinkInterface>,
    connected_clock_hz: u32,
    reset_asserted: bool,
    selected_ap: u8,
    native_flash: Option<NativeFlashInfo>,
}

impl Drop for JLinkSession {
    fn drop(&mut self) {
        self.port.close();
    }
}

impl JLinkSession {
    pub fn open(
        serial_number: &str,
        device_hint: Option<&str>,
        core_hint: Option<&str>,
    ) -> Result<Self, String> {
        Self::open_inner(serial_number, device_hint, core_hint, true)
    }

    #[cfg(test)]
    fn open_direct(
        serial_number: &str,
        device_hint: Option<&str>,
        core_hint: Option<&str>,
    ) -> Result<Self, String> {
        Self::open_inner(serial_number, device_hint, core_hint, false)
    }

    fn open_inner(
        serial_number: &str,
        device_hint: Option<&str>,
        core_hint: Option<&str>,
        allow_native_flash: bool,
    ) -> Result<Self, String> {
        let endpoint = parse_endpoint(serial_number)?;
        let device_hint = device_hint.unwrap_or("").trim().to_string();
        let core_hint = core_hint.unwrap_or("").trim().to_string();
        let mut port = RealJLinkPort::new(endpoint.clone(), &device_hint, &core_hint);
        port.open()?;
        let version = port.version();
        let native_flash = if allow_native_flash && !native_flash_disabled() {
            match resolve_native_flash_info(&device_hint) {
                Ok(info) => info,
                Err(error) => {
                    eprintln!(
                        "J-Link: 无法读取 SEGGER 器件库，原版 Flash 下载算法将不可用（直连协议不受影响）: {error}"
                    );
                    None
                }
            }
        } else {
            None
        };
        Ok(Self {
            port: Box::new(port),
            endpoint,
            device_hint,
            core_hint,
            version,
            dpidr: 0,
            connected_interface: None,
            connected_clock_hz: 0,
            reset_asserted: false,
            selected_ap: 0,
            native_flash,
        })
    }

    #[cfg(test)]
    fn from_port(port: Box<dyn JLinkPort>, device_hint: &str, core_hint: &str) -> Self {
        let version = port.version();
        Self {
            port,
            endpoint: JLinkEndpoint::Usb(0),
            device_hint: device_hint.to_string(),
            core_hint: core_hint.to_string(),
            version,
            dpidr: 0,
            connected_interface: None,
            connected_clock_hz: 0,
            reset_asserted: false,
            selected_ap: 0,
            native_flash: None,
        }
    }

    pub fn label(&self) -> String {
        self.port.label()
    }

    pub fn close(&mut self) {
        self.port.close();
        self.connected_interface = None;
        self.connected_clock_hz = 0;
        self.reset_asserted = false;
        self.selected_ap = 0;
    }

    /// Snapshot used by the desktop UI before choosing the native J-Link Flash
    /// download path.
    pub fn status(&self, session_id: u32) -> JLinkSessionStatus {
        JLinkSessionStatus {
            session_id,
            mode: "direct".to_string(),
            native_flash: self.native_flash.is_some(),
            device: self
                .native_flash
                .as_ref()
                .map(|info| info.device_name.clone()),
            flash_areas: self
                .native_flash
                .as_ref()
                .map(|info| info.flash_areas.clone())
                .unwrap_or_default(),
        }
    }

    /// Device name reported by SEGGER's offline device database, when available.
    pub fn native_flash_device(&self) -> Option<String> {
        self.native_flash
            .as_ref()
            .map(|info| info.device_name.clone())
    }

    fn native_flash_areas(&self) -> Vec<(u32, u32)> {
        self.native_flash
            .as_ref()
            .map(|info| info.flash_areas.clone())
            .unwrap_or_default()
    }

    /// Run one Flash operation through SEGGER's native download engine while
    /// preserving a direct-protocol debug session on both sides of the handover.
    fn with_segger_flash_session<T>(
        &mut self,
        operation: impl FnOnce(&mut SeggerFlashPort) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.native_flash.is_none() {
            return Err(
                "当前 J-Link 会话未启用 SEGGER 原版 Flash 下载算法（动态库不可用或器件不在 SEGGER 器件库中）"
                    .into(),
            );
        }
        let Some(interface) = self.connected_interface else {
            return Err("J-Link 目标尚未连接".into());
        };
        if self.connected_clock_hz == 0 {
            return Err("J-Link 直连会话缺少有效时钟配置".into());
        }
        let endpoint = self.endpoint.clone();
        let device_hint = self.device_hint.clone();
        let core_hint = self.core_hint.clone();
        let clock_hz = self.connected_clock_hz;
        let reset_asserted = self.reset_asserted;

        // Release the direct transport before the SEGGER engine opens the
        // same USB/TCP probe. Keeping both transports open would violate the
        // single-owner requirement of J-Link probes.
        let placeholder = RealJLinkPort::new(endpoint.clone(), &device_hint, &core_hint);
        let old_port = std::mem::replace(&mut self.port, Box::new(placeholder));
        drop(old_port);
        self.connected_interface = None;
        self.connected_clock_hz = 0;
        self.reset_asserted = false;
        self.selected_ap = 0;
        self.dpidr = 0;

        let flash_result = (|| -> Result<T, String> {
            let mut flash = SeggerFlashPort::try_new(&endpoint, &device_hint, &core_hint)?
                .ok_or_else(|| {
                    format!(
                        "J-Link 原版 Flash 下载算法不可用：器件 {} 不在 SEGGER 器件库中",
                        device_hint
                    )
                })?;
            flash.open()?;
            flash.connect(interface, clock_hz, &device_hint, &core_hint)?;
            let value = operation(&mut flash)?;
            flash.close();
            Ok(value)
        })();

        // Restore the direct-protocol session even when Flash programming
        // failed so the workbench can continue debugging or report errors.
        let mut direct = RealJLinkPort::new(endpoint, &device_hint, &core_hint);
        let restore_result = direct.open().and_then(|_| {
            direct.connect(interface, clock_hz, &device_hint, &core_hint)?;
            if reset_asserted {
                direct.set_reset(true)?;
            }
            Ok(())
        });
        if restore_result.is_ok() {
            self.dpidr = direct.target_id();
            self.port = Box::new(direct);
            self.connected_interface = Some(interface);
            self.connected_clock_hz = clock_hz;
            self.reset_asserted = reset_asserted;
            self.selected_ap = 0;
        } else {
            self.port = Box::new(direct);
            self.connected_interface = None;
            self.connected_clock_hz = 0;
            self.reset_asserted = false;
            self.selected_ap = 0;
        }
        match (flash_result, restore_result) {
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(error)) => Err(format!(
                "J-Link 原版 Flash 操作已完成，但恢复直连协议会话失败: {error}"
            )),
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(restore_error)) => Err(format!(
                "{error}；同时恢复直连协议会话失败: {restore_error}"
            )),
        }
    }

    /// Program through SEGGER's own Flash download algorithm. The probe is
    /// controlled by the direct protocol before/after this call; only the Flash
    /// operation itself uses the vendor engine at `JLINKARM_WriteMem`.
    pub fn program_flash(
        &mut self,
        segments: &[(u32, Vec<u8>)],
        verify: bool,
    ) -> Result<u64, String> {
        if self.native_flash.is_none() {
            return Err(
                "当前 J-Link 会话未启用 SEGGER 原版 Flash 下载算法（动态库不可用或器件不在 SEGGER 器件库中）"
                    .into(),
            );
        }
        if self.connected_interface.is_none() {
            return Err("J-Link 目标尚未连接".into());
        }
        let areas = self.native_flash_areas();
        let mut total = 0u64;
        for (address, data) in segments {
            if data.is_empty() {
                continue;
            }
            let end = u64::from(*address)
                .checked_add(data.len() as u64)
                .ok_or_else(|| "Flash 地址范围溢出".to_string())?;
            if end > u64::from(u32::MAX) + 1 {
                return Err("Flash 地址超出 32 位范围".into());
            }
            let in_flash = areas.iter().any(|(start, size)| {
                let start = u64::from(*start);
                let limit = start + u64::from(*size);
                u64::from(*address) >= start && end <= limit
            });
            if !in_flash {
                return Err(format!(
                    "地址范围 0x{:08x}–0x{:08x} 不在 J-Link 器件库定义的 Flash 区域内",
                    address,
                    end - 1
                ));
            }
            total = total.saturating_add(data.len() as u64);
        }
        self.with_segger_flash_session(|flash| flash.program_native_flash(segments))?;
        if verify {
            for (address, data) in segments {
                let mut offset = 0usize;
                while offset < data.len() {
                    let chunk = (data.len() - offset).min(64 * 1024);
                    let read =
                        self.port
                            .read_memory(address.wrapping_add(offset as u32), chunk, 4)?;
                    if read.len() != chunk {
                        return Err(format!(
                            "J-Link Flash 校验读取长度不匹配: 地址 0x{:08x}",
                            address.wrapping_add(offset as u32)
                        ));
                    }
                    if read != data[offset..offset + chunk] {
                        let index = read
                            .iter()
                            .zip(&data[offset..offset + chunk])
                            .position(|(a, b)| a != b)
                            .unwrap_or(0);
                        return Err(format!(
                            "J-Link Flash 校验失败: 地址 0x{:08x} 读取 0x{:02x}，期望 0x{:02x}",
                            address.wrapping_add((offset + index) as u32),
                            read[index],
                            data[offset + index]
                        ));
                    }
                    offset += chunk;
                }
            }
        }
        Ok(total)
    }

    pub fn erase_chip_native(&mut self) -> Result<(), String> {
        if self.native_flash.is_none() {
            return Err(
                "当前 J-Link 会话未启用 SEGGER 原版 Flash 下载算法（动态库不可用或器件不在 SEGGER 器件库中）"
                    .into(),
            );
        }
        if self.connected_interface.is_none() {
            return Err("J-Link 目标尚未连接".into());
        }
        self.with_segger_flash_session(|flash| flash.erase_native_flash())
    }

    fn read_word(&mut self, address: u32) -> Result<u32, String> {
        let bytes = self.port.read_memory(address, 4, 4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
    }

    fn write_word(&mut self, address: u32, value: u32) -> Result<(), String> {
        self.port.write_memory(address, &value.to_le_bytes(), 4)
    }

    fn wait_register_ready(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            if self.read_word(DHCSR)? & S_REGRDY != 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("J-Link: Cortex-M DCRSR transfer timed out".into());
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    fn read_core_register(&mut self, selector: u8) -> Result<u32, String> {
        // ProbeX selectors are Cortex-M DCRSR.REGSEL values, including
        // 0x18..0x1f (security/stack limits), 0x21 (FPSCR) and 0x40..0x5f
        // (S0..S31) on ARMv8-M. Do not truncate them to 5 bits.
        self.write_word(DCRSR, u32::from(selector))?;
        self.wait_register_ready()?;
        self.read_word(DCRDR)
    }

    fn write_core_register(&mut self, selector: u8, value: u32) -> Result<(), String> {
        self.write_word(DCRDR, value)?;
        self.write_word(DCRSR, (1 << 16) | u32::from(selector))?;
        self.wait_register_ready()
    }

    fn connect_interface(
        &mut self,
        interface: JLinkInterface,
        clock_hz: u32,
    ) -> Result<u32, String> {
        if clock_hz == 0 {
            return Err("J-Link 调试时钟不能为 0".into());
        }
        if self
            .connected_interface
            .is_some_and(|current| current != interface)
        {
            // An interface change needs a fresh target connection. The probe
            // itself may already be open from the discovery/open command.
            self.port.close();
            self.reset_asserted = false;
            self.connected_interface = None;
            self.connected_clock_hz = 0;
        }
        self.port
            .connect(interface, clock_hz, &self.device_hint, &self.core_hint)?;
        self.connected_interface = Some(interface);
        self.connected_clock_hz = clock_hz;
        self.dpidr = self.port.target_id();
        self.selected_ap = 0;
        Ok(self.dpidr)
    }

    fn handle_control(&mut self, opcode: u8, payload: &[u8]) -> Result<FrameResponse, String> {
        match opcode {
            CONTROL_HELLO => {
                if !payload.is_empty() && payload[0] != PROBEX_PROTOCOL_MAJOR {
                    return Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED));
                }
                let mut out = vec![PROBEX_PROTOCOL_MAJOR, PROBEX_PROTOCOL_MINOR, 0];
                out.extend_from_slice(&(PROBEX_PAYLOAD_MAX as u16).to_le_bytes());
                push_u32(&mut out, 0);
                push_u32(&mut out, 1_000_000);
                Ok(FrameResponse::ok(out))
            }
            CONTROL_ENUM_TUNNELS => Ok(FrameResponse::ok(vec![
                2,
                CONTROL_TUNNEL,
                1,
                0,
                ARM_TUNNEL,
                1,
                0,
            ])),
            CONTROL_GET_LIMITS => {
                let mut out = Vec::with_capacity(6);
                out.extend_from_slice(&(PROBEX_PAYLOAD_MAX as u16).to_le_bytes());
                out.extend_from_slice(&(PROBEX_PAYLOAD_MAX as u16).to_le_bytes());
                out.extend_from_slice(&[1, 1]);
                Ok(FrameResponse::ok(out))
            }
            CONTROL_GET_FIRMWARE_INFO => {
                let version = format!("JLinkARM {}", self.version);
                let bytes = version.as_bytes();
                let mut out = vec![1, JLINK_PROFILE_ID, bytes.len().min(255) as u8, 0, 0];
                out.extend_from_slice(&bytes[..bytes.len().min(255)]);
                Ok(FrameResponse::ok(out))
            }
            CONTROL_ENUM_DEBUG_TRANSPORTS => {
                let bitmap = encode_freq_bitmap(JLINK_SPEEDS_HZ);
                let kinds: &[u8] = &[3u8];
                let mut out = vec![kinds.len() as u8, 0, 0, 0];
                for &kind in kinds {
                    out.push(kind);
                    out.push(1);
                    out.push(0);
                    out.push(0);
                    push_u32(&mut out, *JLINK_SPEEDS_HZ.last().unwrap_or(&1_000_000));
                    for word in bitmap {
                        push_u32(&mut out, word);
                    }
                }
                Ok(FrameResponse::ok(out))
            }
            CONTROL_GET_NATIVE_CAPS => {
                // Advertise no ProbeX-native batch actions. Basic Cortex-M
                // debug still works through the generic ARM tunnel frames.
                let mut out = vec![1, 1, 0, 0];
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                Ok(FrameResponse::ok(out))
            }
            CONTROL_RELEASE => {
                self.close();
                Ok(FrameResponse::empty())
            }
            CONTROL_ELECTRICAL | CONTROL_CONFIGURE | CONTROL_STATUS => {
                Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED))
            }
            _ => Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED)),
        }
    }

    fn handle_transfer_swd(&mut self, payload: &[u8]) -> Result<FrameResponse, String> {
        if payload.len() < 8 {
            return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
        }
        if self.connected_interface != Some(JLinkInterface::Swd) {
            return Ok(FrameResponse::status(PROBEX_STATUS_NOT_CONFIGURED));
        }
        let flags = payload[4];
        let ap = flags & 1 != 0;
        let read = flags & 2 != 0;
        let offset = flags & 0x0c;
        if read {
            let value = self.port.read_dap_register(ap, offset)?;
            let mut out = vec![1, 0, 0, 0];
            push_u32(&mut out, value);
            Ok(FrameResponse::ok(out))
        } else {
            if payload.len() < 12 {
                return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
            }
            let value = u32::from_le_bytes(payload[8..12].try_into().expect("four bytes"));
            self.port.write_dap_register(ap, offset, value)?;
            if !ap && offset == 8 {
                self.selected_ap = ((value >> 24) & 0xff) as u8;
            }
            Ok(FrameResponse::ok(vec![1]))
        }
    }

    fn handle_core_registers(&mut self, payload: &[u8]) -> Result<FrameResponse, String> {
        if payload.len() < 6 {
            return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
        }
        let ap = payload[4];
        let count = usize::from(payload[5]);
        if count == 0 || count > 16 || payload.len() != 6 + count * 6 {
            return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
        }
        if ap != 0 {
            return Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED));
        }
        self.select_ap0()?;
        let mut out = Vec::with_capacity(1 + count * 5);
        out.push(count as u8);
        for index in 0..count {
            let offset = 6 + index * 6;
            let kind = payload[offset];
            let selector = payload[offset + 1];
            let argument = u32::from_le_bytes(
                payload[offset + 2..offset + 6]
                    .try_into()
                    .expect("four bytes"),
            );
            match kind {
                0 => {
                    let value = self.read_core_register(selector)?;
                    out.push(PROBEX_STATUS_OK);
                    push_u32(&mut out, value);
                }
                1 => {
                    self.write_core_register(selector, argument)?;
                    out.push(PROBEX_STATUS_OK);
                    push_u32(&mut out, argument);
                }
                _ => {
                    out.push(PROBEX_STATUS_INVALID_ARGUMENT);
                    push_u32(&mut out, 0);
                }
            }
        }
        Ok(FrameResponse::ok(out))
    }

    fn select_ap0(&mut self) -> Result<(), String> {
        if self.connected_interface.is_some() && self.selected_ap != 0 {
            // A DFP hook may leave DP SELECT pointing at an auxiliary AP.
            // Host memory/register access in this backend is fixed to AP 0.
            self.port.write_dap_register(false, 8, 0)?;
            self.selected_ap = 0;
        }
        Ok(())
    }

    fn handle_arm(&mut self, opcode: u8, payload: &[u8]) -> Result<FrameResponse, String> {
        match opcode {
            ARM_OP_PROBE_SWD => {
                if payload.len() < 4 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
                }
                let clock = u32::from_le_bytes(payload[0..4].try_into().expect("four bytes"));
                let _ = self.connect_interface(JLinkInterface::Swd, clock)?;
                let mut out = vec![1, 0, 0, 0];
                push_u32(&mut out, self.dpidr);
                Ok(FrameResponse::ok(out))
            }
            ARM_OP_ATTACH_JTAG => {
                if payload.len() < 4 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
                }
                let clock = u32::from_le_bytes(payload[0..4].try_into().expect("four bytes"));
                let _ = self.connect_interface(JLinkInterface::Jtag, clock)?;
                let mut out = Vec::with_capacity(4);
                push_u32(&mut out, self.dpidr);
                Ok(FrameResponse::ok(out))
            }
            ARM_OP_TRANSFER_SWD => self.handle_transfer_swd(payload),
            ARM_OP_MEM_READ => {
                if payload.len() < 12 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
                }
                let address = u32::from_le_bytes(payload[4..8].try_into().expect("four bytes"));
                let words = u16::from_le_bytes(payload[8..10].try_into().expect("two bytes"));
                let ap = payload[10];
                if words == 0 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
                }
                if self.connected_interface.is_none() {
                    return Ok(FrameResponse::status(PROBEX_STATUS_NOT_CONFIGURED));
                }
                if ap != 0 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED));
                }
                self.select_ap0()?;
                let length = usize::from(words) * 4;
                let bytes = self.port.read_memory(address, length, 4)?;
                Ok(FrameResponse::ok(bytes))
            }
            ARM_OP_MEM_WRITE => {
                if payload.len() < 12 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
                }
                let address = u32::from_le_bytes(payload[4..8].try_into().expect("four bytes"));
                let words = usize::from(u16::from_le_bytes(
                    payload[8..10].try_into().expect("two bytes"),
                ));
                let ap = payload[10];
                if words == 0 || payload.len() != 12 + words * 4 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT));
                }
                if self.connected_interface.is_none() {
                    return Ok(FrameResponse::status(PROBEX_STATUS_NOT_CONFIGURED));
                }
                if ap != 0 {
                    return Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED));
                }
                self.select_ap0()?;
                self.port.write_memory(address, &payload[12..], 4)?;
                Ok(FrameResponse::empty())
            }
            ARM_OP_CORE_REGISTER_BATCH => self.handle_core_registers(payload),
            ARM_OP_NRESET => {
                if self.connected_interface.is_none() {
                    return Ok(FrameResponse::status(PROBEX_STATUS_NOT_CONFIGURED));
                }
                match payload.first().copied() {
                    Some(0) => Ok(FrameResponse::ok(vec![u8::from(self.reset_asserted)])),
                    Some(1) => {
                        self.port.set_reset(true)?;
                        self.reset_asserted = true;
                        Ok(FrameResponse::ok(vec![1]))
                    }
                    Some(2) => {
                        self.port.set_reset(false)?;
                        self.reset_asserted = false;
                        Ok(FrameResponse::ok(vec![0]))
                    }
                    _ => Ok(FrameResponse::status(PROBEX_STATUS_INVALID_ARGUMENT)),
                }
            }
            ARM_OP_GET_DFP_CAPS => Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED)),
            ARM_OP_ATTACH_JTAG_CHAIN | ARM_OP_SWJ_PINS | ARM_OP_EXECUTE_DAP_BATCH => {
                Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED))
            }
            ARM_OP_RTT | ARM_OP_NATIVE_DEBUG | ARM_OP_STRICT_DUMP => {
                Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED))
            }
            _ => Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED)),
        }
    }

    /// Translate one ProbeX V2.0 request into the J-Link-backed subset.
    pub fn exchange(
        &mut self,
        tunnel: u8,
        opcode: u8,
        _aux: u8,
        payload: &[u8],
    ) -> Result<FrameResponse, String> {
        match tunnel {
            CONTROL_TUNNEL => self.handle_control(opcode, payload),
            ARM_TUNNEL => self.handle_arm(opcode, payload),
            _ => Ok(FrameResponse::status(PROBEX_STATUS_UNSUPPORTED)),
        }
    }
}

fn encode_freq_bitmap(frequencies_hz: &[u32]) -> [u32; 4] {
    const SUB_MHZ_KHZ: [u32; 12] = [100, 125, 200, 250, 300, 400, 500, 600, 700, 750, 800, 900];
    let mut words = [0u32; 4];
    let mut set_bit = |bit: usize| {
        words[bit / 32] |= 1u32 << (bit % 32);
    };
    for &hz in frequencies_hz {
        if hz < 1_000_000 {
            let khz = (hz + 500) / 1000;
            if let Some(index) = SUB_MHZ_KHZ.iter().position(|candidate| *candidate == khz) {
                set_bit(101 + index);
            }
        } else {
            let mhz = (hz + 500_000) / 1_000_000;
            if (1..=100).contains(&mhz) {
                set_bit(mhz as usize);
            }
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cortex_bridge::{ArmExchange, CortexWireBridge, ExchangeReply};
    use probex_cortex::programmer::{Arm, ArmLink};
    use std::collections::HashMap;

    struct MockPort {
        connected: bool,
        interface: Option<JLinkInterface>,
        clock: u32,
        device: String,
        target_id: u32,
        memory: HashMap<u32, u8>,
        registers: [u32; 128],
        dcrdr: u32,
        dap_registers: HashMap<(bool, u8), u32>,
        reset_asserted: bool,
    }

    impl MockPort {
        fn new() -> Self {
            let mut memory = HashMap::new();
            for byte in (DHCSR..DHCSR + 4).step_by(1) {
                memory.insert(byte, 0);
            }
            // Initial debug state: S_REGRDY set so the first DCRSR write is
            // unambiguously cleared by the emulated core.
            memory.insert(DHCSR + 2, 0x01);
            Self {
                connected: false,
                interface: None,
                clock: 0,
                device: String::new(),
                target_id: 0x2ba0_1477,
                memory,
                registers: {
                    let mut registers = [0u32; 128];
                    registers[0] = 0x1111_1111;
                    registers[1] = 0x2222_2222;
                    registers[15] = 0x0800_0101;
                    registers[16] = 0x0100_0000;
                    registers[17] = 0x2000_1000;
                    registers[18] = 0x2000_2000;
                    registers[20] = 0x0000_0101;
                    registers[0x21] = 0x0300_0000;
                    registers[0x40] = 0xdead_c0de;
                    registers
                },
                dcrdr: 0,
                dap_registers: HashMap::new(),
                reset_asserted: false,
            }
        }

        fn read_word(&self, address: u32) -> u32 {
            let mut bytes = [0u8; 4];
            for (offset, byte) in bytes.iter_mut().enumerate() {
                *byte = *self.memory.get(&(address + offset as u32)).unwrap_or(&0);
            }
            u32::from_le_bytes(bytes)
        }

        fn write_word(&mut self, address: u32, value: u32) {
            for (offset, byte) in value.to_le_bytes().iter().enumerate() {
                self.memory.insert(address + offset as u32, *byte);
            }
        }

        fn set_reg_ready(&mut self, ready: bool) {
            let mut dhcsr = self.read_word(DHCSR);
            if ready {
                dhcsr |= S_REGRDY;
            } else {
                dhcsr &= !S_REGRDY;
            }
            self.write_word(DHCSR, dhcsr);
        }
    }

    impl JLinkPort for MockPort {
        fn label(&self) -> String {
            "Mock J-Link".into()
        }

        fn version(&self) -> String {
            "9.99.9".into()
        }

        fn open(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn close(&mut self) {
            self.connected = false;
            self.interface = None;
        }

        fn connect(
            &mut self,
            interface: JLinkInterface,
            clock_hz: u32,
            device_hint: &str,
            core_hint: &str,
        ) -> Result<(), String> {
            self.connected = true;
            self.interface = Some(interface);
            self.clock = clock_hz;
            self.device = if device_hint.is_empty() {
                core_hint.to_string()
            } else {
                device_hint.to_string()
            };
            Ok(())
        }

        fn target_id(&self) -> u32 {
            self.target_id
        }

        fn read_memory(
            &mut self,
            address: u32,
            length: usize,
            _access: u8,
        ) -> Result<Vec<u8>, String> {
            if !self.connected {
                return Err("not connected".into());
            }
            if address == DCRDR {
                return Ok(self.dcrdr.to_le_bytes()[..length.min(4)].to_vec());
            }
            Ok((0..length)
                .map(|offset| *self.memory.get(&(address + offset as u32)).unwrap_or(&0))
                .collect())
        }

        fn write_memory(&mut self, address: u32, data: &[u8], _access: u8) -> Result<(), String> {
            if !self.connected {
                return Err("not connected".into());
            }
            if address == DCRDR && data.len() == 4 {
                self.dcrdr = u32::from_le_bytes(data.try_into().expect("four bytes"));
                return Ok(());
            }
            if address == DCRSR && data.len() == 4 {
                let value = u32::from_le_bytes(data.try_into().expect("four bytes"));
                self.set_reg_ready(false);
                let selector = (value & 0x7f) as usize;
                if value & (1 << 16) != 0 {
                    self.registers[selector] = self.dcrdr;
                } else {
                    self.dcrdr = self.registers[selector];
                }
                self.set_reg_ready(true);
                return Ok(());
            }
            for (offset, byte) in data.iter().enumerate() {
                self.memory.insert(address + offset as u32, *byte);
            }
            Ok(())
        }

        fn read_dap_register(&mut self, ap: bool, offset: u8) -> Result<u32, String> {
            if let Some(value) = self.dap_registers.get(&(ap, offset)) {
                if !ap && offset == 4 {
                    return Ok(*value | 0xa000_0000);
                }
                return Ok(*value);
            }
            Ok(match (ap, offset) {
                (false, 0) => self.target_id,
                (false, 4) => 0xa000_0000,
                _ => 0,
            })
        }

        fn write_dap_register(&mut self, ap: bool, offset: u8, value: u32) -> Result<(), String> {
            self.dap_registers.insert((ap, offset), value);
            Ok(())
        }

        fn set_reset(&mut self, asserted: bool) -> Result<(), String> {
            self.reset_asserted = asserted;
            Ok(())
        }
    }

    fn session() -> JLinkSession {
        JLinkSession::from_port(Box::new(MockPort::new()), "STM32F407VG", "Cortex-M4")
    }

    #[test]
    fn discovery_reports_arm_transports_without_claiming_native_features() {
        let mut session = session();
        let hello = session
            .exchange(CONTROL_TUNNEL, CONTROL_HELLO, 0, &[2, 2, 0, 0, 0xfc, 0x1f])
            .unwrap();
        assert_eq!(hello.status, PROBEX_STATUS_OK);
        assert_eq!(hello.payload[0], PROBEX_PROTOCOL_MAJOR);
        assert_eq!(
            u16::from_le_bytes(hello.payload[3..5].try_into().unwrap()),
            PROBEX_PAYLOAD_MAX as u16
        );

        let transports = session
            .exchange(CONTROL_TUNNEL, CONTROL_ENUM_DEBUG_TRANSPORTS, 0, &[])
            .unwrap();
        assert_eq!(transports.status, PROBEX_STATUS_OK);
        assert_eq!(transports.payload[0], 1);
        assert_eq!(transports.payload[4], 3);
        let record = &transports.payload[4..28];
        let max_hz = u32::from_le_bytes(record[4..8].try_into().unwrap());
        let bitmap = [
            u32::from_le_bytes(record[8..12].try_into().unwrap()),
            u32::from_le_bytes(record[12..16].try_into().unwrap()),
            u32::from_le_bytes(record[16..20].try_into().unwrap()),
            u32::from_le_bytes(record[20..24].try_into().unwrap()),
        ];
        assert_eq!(bitmap, encode_freq_bitmap(JLINK_SPEEDS_HZ));
        assert_eq!(max_hz, 20_000_000);

        let caps = session
            .exchange(CONTROL_TUNNEL, CONTROL_GET_NATIVE_CAPS, 0, &[])
            .unwrap();
        assert_eq!(caps.status, PROBEX_STATUS_OK);
        assert_eq!(caps.payload[4..12], [0u8; 8]);
        assert_eq!(
            session
                .exchange(CONTROL_TUNNEL, CONTROL_CONFIGURE, 0, &[1, 0])
                .unwrap()
                .status,
            PROBEX_STATUS_UNSUPPORTED
        );
    }

    #[test]
    fn swd_attach_and_power_up_sequence_use_the_compatibility_transport() {
        let mut session = session();
        let mut probe_payload = 4_000_000u32.to_le_bytes().to_vec();
        probe_payload.extend_from_slice(&[0, 0, 0, 0]);
        let probe = session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &probe_payload)
            .unwrap();
        assert_eq!(probe.status, PROBEX_STATUS_OK);
        assert_eq!(probe.payload[0], 1);
        assert_eq!(
            u32::from_le_bytes(probe.payload[4..8].try_into().unwrap()),
            0x2ba0_1477
        );

        let mut write_ack = Vec::new();
        for (offset, value) in [(0u8, 0x1eu32), (8, 0), (4, 0x5000_0000)] {
            let mut body = 4_000_000u32.to_le_bytes().to_vec();
            body.push(offset);
            body.push(0);
            body.push(0);
            body.push(0);
            body.extend_from_slice(&value.to_le_bytes());
            let reply = session
                .exchange(ARM_TUNNEL, ARM_OP_TRANSFER_SWD, 0, &body)
                .unwrap();
            assert_eq!(reply.status, PROBEX_STATUS_OK);
            assert_eq!(reply.payload, vec![1]);
            write_ack.push(offset);
        }
        assert_eq!(write_ack, vec![0, 8, 4]);

        let mut read_ctrl = 4_000_000u32.to_le_bytes().to_vec();
        read_ctrl.extend_from_slice(&[2 | 4, 0, 0, 0]);
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_TRANSFER_SWD, 0, &read_ctrl)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        assert_eq!(reply.payload[0], 1);
        assert_eq!(reply.payload[7] & 0xa0, 0xa0);
    }

    #[test]
    fn core_register_batch_uses_dcrsr_dcrdr_and_preserves_special_packing() {
        let mut session = session();
        session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &4_000_000u32.to_le_bytes())
            .unwrap();
        let selectors = [0u8, 1, 15, 16, 17, 18, 20, 0x21, 0x40];
        let mut payload = 4_000_000u32.to_le_bytes().to_vec();
        payload.push(0);
        payload.push(selectors.len() as u8);
        for selector in selectors {
            payload.extend_from_slice(&[0, selector, 0, 0, 0, 0]);
        }
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_CORE_REGISTER_BATCH, 0, &payload)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        assert_eq!(reply.payload[0], selectors.len() as u8);
        let values: Vec<u32> = (0..selectors.len())
            .map(|index| {
                let offset = 1 + index * 5 + 1;
                u32::from_le_bytes(reply.payload[offset..offset + 4].try_into().unwrap())
            })
            .collect();
        assert_eq!(
            values,
            vec![
                0x1111_1111,
                0x2222_2222,
                0x0800_0101,
                0x0100_0000,
                0x2000_1000,
                0x2000_2000,
                0x101,
                0x0300_0000,
                0xdead_c0de
            ]
        );

        let mut write = 4_000_000u32.to_le_bytes().to_vec();
        write.extend_from_slice(&[0, 1, 1, 0, 0x78, 0x56, 0x34, 0x12]);
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_CORE_REGISTER_BATCH, 0, &write)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        assert_eq!(reply.payload, vec![1, 0, 0x78, 0x56, 0x34, 0x12]);
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_CORE_REGISTER_BATCH, 0, &write[..10])
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_INVALID_ARGUMENT);
    }

    #[test]
    fn memory_frames_are_word_aligned_and_multi_ap_is_refused() {
        let mut session = session();
        session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &4_000_000u32.to_le_bytes())
            .unwrap();
        let mut write = 4_000_000u32.to_le_bytes().to_vec();
        write.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        write.extend_from_slice(&1u16.to_le_bytes());
        write.extend_from_slice(&[0, 0]);
        write.extend_from_slice(&0xdead_beefu32.to_le_bytes());
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_MEM_WRITE, 0, &write)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);

        let mut read = 4_000_000u32.to_le_bytes().to_vec();
        read.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        read.extend_from_slice(&1u16.to_le_bytes());
        read.extend_from_slice(&[0, 0]);
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_MEM_READ, 0, &read)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        assert_eq!(reply.payload, 0xdead_beefu32.to_le_bytes());

        read[10] = 1;
        assert_eq!(
            session
                .exchange(ARM_TUNNEL, ARM_OP_MEM_READ, 0, &read)
                .unwrap()
                .status,
            PROBEX_STATUS_UNSUPPORTED
        );
        write[10] = 1;
        assert_eq!(
            session
                .exchange(ARM_TUNNEL, ARM_OP_MEM_WRITE, 0, &write)
                .unwrap()
                .status,
            PROBEX_STATUS_UNSUPPORTED
        );
    }

    #[test]
    fn reset_release_and_unsupported_features_have_explicit_replies() {
        let mut session = session();
        session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &4_000_000u32.to_le_bytes())
            .unwrap();
        let assert = session
            .exchange(ARM_TUNNEL, ARM_OP_NRESET, 0, &[1])
            .unwrap();
        assert_eq!(assert.payload, vec![1]);
        let release = session
            .exchange(ARM_TUNNEL, ARM_OP_NRESET, 0, &[2])
            .unwrap();
        assert_eq!(release.payload, vec![0]);
        let query = session
            .exchange(ARM_TUNNEL, ARM_OP_NRESET, 0, &[0])
            .unwrap();
        assert_eq!(query.payload, vec![0]);

        assert_eq!(
            session
                .exchange(ARM_TUNNEL, ARM_OP_GET_DFP_CAPS, 0, &[])
                .unwrap()
                .status,
            PROBEX_STATUS_UNSUPPORTED
        );
        assert_eq!(
            session
                .exchange(ARM_TUNNEL, ARM_OP_STRICT_DUMP, 0, &[])
                .unwrap()
                .status,
            PROBEX_STATUS_UNSUPPORTED
        );

        let release = session
            .exchange(CONTROL_TUNNEL, CONTROL_RELEASE, 0, &[])
            .unwrap();
        assert_eq!(release.status, PROBEX_STATUS_OK);
        let mut detached_read = vec![0u8; 12];
        detached_read[8..10].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            session
                .exchange(ARM_TUNNEL, ARM_OP_MEM_READ, 0, &detached_read)
                .unwrap()
                .status,
            PROBEX_STATUS_NOT_CONFIGURED
        );
    }

    #[test]
    fn serial_numbers_accept_both_listing_and_numeric_forms() {
        assert_eq!(parse_serial_number("JLINK-123456").unwrap(), 123456);
        assert_eq!(parse_serial_number("123456").unwrap(), 123456);
        assert!(parse_serial_number("JLINK-0").is_err());
        assert!(parse_serial_number("USB-0001:002").is_err());
    }

    #[test]
    fn network_endpoints_are_parsed_separately_from_usb_serials() {
        assert_eq!(
            parse_endpoint("JLINK-IP:192.168.1.34:19020").unwrap(),
            JLinkEndpoint::Ip {
                host: "192.168.1.34".into(),
                port: 19020
            }
        );
        assert_eq!(
            parse_endpoint("JLINK-IP:192.168.1.34").unwrap(),
            JLinkEndpoint::Ip {
                host: "192.168.1.34".into(),
                port: 19020
            }
        );
        assert_eq!(
            parse_endpoint("JLINK-IP:[fe80::1]:19021").unwrap(),
            JLinkEndpoint::Ip {
                host: "fe80::1".into(),
                port: 19021
            }
        );
        assert_eq!(
            parse_endpoint("JLINK-123456").unwrap(),
            JLinkEndpoint::Usb(123456)
        );
        assert_eq!(
            endpoint_serial("192.168.1.34", 19020),
            "JLINK-IP:192.168.1.34:19020"
        );
        assert!(parse_endpoint("JLINK-IP:192.168.1.34:0").is_err());
        assert!(parse_endpoint("JLINK-IP::19020").is_err());
    }

    fn wire_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex byte"))
            .collect()
    }

    #[test]
    fn direct_protocol_frames_match_captured_jlink_wire_bytes() {
        // Reference frames were captured from SEGGER J-Link V9.62 firmware
        // while connecting to an STM32H743XI over SWD. They pin the direct
        // protocol implementation to the real wire format.
        assert_eq!(
            swd_line_reset_command(),
            wire_hex("cf000b01ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000e007ffffffffffffff9ee7ffffffffffffffb6edffffffffffffff0000a5000000000000")
        );
        let (request, data) = swd_write_command(0x81, 0x1e);
        assert_eq!(request, wire_hex("cf000d00ff008100"));
        assert_eq!(data, wire_hex("cf002800ffffffffff1e00000000"));
        assert_eq!(dap_begin_command(), wire_hex("1a0000000100000000"));
        // One-word memory read via [write TAR, read DRW] and one-word write
        // via [write TAR, write DRW].
        assert_eq!(
            dap_batch_command(&[
                (0x0800_0000, 0, 0, 0, DAP_FLAGS_WRITE_TAR),
                (0, 0, 0, 0, DAP_FLAGS_READ_DRW),
            ]),
            wire_hex("1a0001000200000000000008000000000000000000000000010100000000000000000000000000000000000003010100")
        );
        assert_eq!(
            dap_batch_command(&[
                (0x2000_0000, 0, 0, 0, DAP_FLAGS_WRITE_TAR),
                (0x1122_3344, 0, 0, 0, DAP_FLAGS_WRITE_DRW),
            ]),
            wire_hex("1a0001000200000000000020000000000000000000000000010100004433221100000000000000000000000003010000")
        );
        assert_eq!(
            dap_single_command(false, 0, None),
            wire_hex("1a000100010000000000000000000000000000000000000000000100")
        );
        assert_eq!(
            dap_single_command(true, 1, Some(0x2000_0000)),
            wire_hex("1a000100010000000000002000000000000000000000000001010000")
        );
        // Captured AP0 CSW read (RegIndex 0, AP 1) and DP CTRL/STAT read
        // (RegIndex 1, AP 0) use flag bytes [reg, ap, 1, 0].
        assert_eq!(
            dap_single_command(true, 0, None),
            wire_hex("1a000100010000000000000000000000000000000000000000010100")
        );
        assert_eq!(
            dap_single_command(false, 1, None),
            wire_hex("1a000100010000000000000000000000000000000000000001000100")
        );
        assert_eq!(
            dap_batch_command(DAP_CONNECT_BATCH_7),
            wire_hex("1a000100070000001e00000000000000000000000000000000000000000000500000000000000000000000000100000000000000000000000000000000000000020000000000005000000000000000000000000001000000000000000000002000000020c80000000100010000000000000000000000000000000000010001001e00000000000000000000000000000000000000")
        );
        assert_eq!(
            dap_batch_command(DAP_CONNECT_BATCH_9),
            wire_hex("1a0001000900000000000050000000000000000000000000010000000000000000000000000000000000000002000000000000500000000000000000000000000100000000000000000000200000002032000000010001001e00000000000000000000000000000000000000010000000000000000000000000000000200000000000000000000000000000000000000f0000100000000000000000000000000000000000200000000000000000000000000000000000000f0000100")
        );
    }

    #[test]
    fn direct_protocol_tcp_round_trip_without_segger_software() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream as TestTcpStream};
        use std::thread;

        fn read_n(stream: &mut TestTcpStream, n: usize) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; n];
            let mut filled = 0;
            while filled < n {
                match stream.read(&mut buf[filled..]) {
                    Ok(0) if filled == 0 => return None,
                    Ok(0) => return None,
                    Ok(k) => filled += k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
            Some(buf)
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let name = b"J-Link Test";
            let mut hello = vec![0x00, 0x29, 0xa0, name.len() as u8];
            hello.extend_from_slice(name);
            stream.write_all(&hello).unwrap();
            let mut tar: u32 = 0;
            let mut memory: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
            loop {
                let Some(prefix) = read_n(&mut stream, 1) else {
                    break;
                };
                assert_eq!(prefix[0], 0x07, "TCP commands must carry 0x07 prefix");
                let Some(cmd) = read_n(&mut stream, 1) else {
                    break;
                };
                match cmd[0] {
                    0x01 => {
                        let version = b"J-Link Fake 1.0";
                        let mut reply = (version.len() as u16).to_le_bytes().to_vec();
                        reply.extend_from_slice(version);
                        stream.write_all(&reply).unwrap();
                    }
                    0xc7 => {
                        assert_eq!(read_n(&mut stream, 1).unwrap(), vec![0x01]);
                        stream.write_all(&[1, 0, 0, 0]).unwrap();
                    }
                    0x05 => {
                        let _ = read_n(&mut stream, 2).unwrap();
                    }
                    0x07 => {
                        stream.write_all(&[0x2b, 0x0d, 0, 0, 0, 1, 1, 1]).unwrap();
                    }
                    0xcf => {
                        let head = read_n(&mut stream, 3).unwrap();
                        assert_eq!(head[0], 0x00);
                        let bitlen = usize::from(head[1]) | (usize::from(head[2]) << 8);
                        let n = bitlen.div_ceil(8);
                        let body = read_n(&mut stream, 2 * n).unwrap();
                        if n == 2 && body[..2] == [0xff, 0x00] {
                            // SWD write request phase: first outgoing byte is
                            // ABORT (0x81) or CTRL/STAT (0xa9).
                            assert!(matches!(body[2], 0x81 | 0xa9));
                        }
                        let mut reply = vec![0u8; n + 1];
                        stream.write_all(&reply).unwrap();
                        let _ = &mut reply;
                    }
                    0x1a => {
                        let head = read_n(&mut stream, 3).unwrap();
                        if head == [0x00, 0x00, 0x00] {
                            // 10-byte DAP begin frame: consume the remaining
                            // 5 bytes and acknowledge.
                            let _ = read_n(&mut stream, 5).unwrap();
                            stream.write_all(&[0, 0, 0, 0]).unwrap();
                            continue;
                        }
                        assert_eq!(head, vec![0x00, 0x01, 0x00]);
                        let count =
                            u32::from_le_bytes(read_n(&mut stream, 4).unwrap().try_into().unwrap())
                                as usize;
                        let body = read_n(&mut stream, count * 20).unwrap();
                        let mut reply = Vec::with_capacity(count * 8);
                        for index in 0..count {
                            let desc = &body[index * 20..(index + 1) * 20];
                            let a = u32::from_le_bytes(desc[0..4].try_into().unwrap());
                            let flags = &desc[16..20];
                            let (reg, ap, read) = (flags[0], flags[1], flags[2] == 1);
                            let mut value: u32 = 0;
                            if ap == 1 && reg == 1 && !read {
                                tar = a;
                            } else if ap == 1 && reg == 3 && read {
                                value = memory
                                    .get(&tar)
                                    .copied()
                                    .unwrap_or(0xAA00_0000 | (tar & 0x00FF_FFFF));
                            } else if ap == 1 && reg == 3 && !read {
                                memory.insert(tar, a);
                            } else if ap == 0 && reg == 0 && read {
                                value = 0x2ba0_1477;
                            } else if read {
                                value = 0x1234_5678;
                            }
                            reply.extend_from_slice(&0u32.to_le_bytes());
                            reply.extend_from_slice(&value.to_le_bytes());
                        }
                        stream.write_all(&reply).unwrap();
                    }
                    0xdd | 0xdc => {}
                    other => panic!("unexpected command 0x{other:02x}"),
                }
            }
        });

        let serial = format!("JLINK-IP:127.0.0.1:{}", addr.port());
        let mut session =
            JLinkSession::open_direct(&serial, Some("STM32H743XI"), Some("Cortex-M7")).unwrap();
        let probe = session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &4_000_000u32.to_le_bytes())
            .unwrap();
        assert_eq!(probe.status, PROBEX_STATUS_OK);
        assert_eq!(
            u32::from_le_bytes(probe.payload[4..8].try_into().unwrap()),
            0x2ba0_1477
        );
        assert_eq!(
            arm_mem_read(&mut session, 0x0800_0000, 4),
            vec![
                0x00, 0x00, 0x00, 0xaa, 0x04, 0x00, 0x00, 0xaa, 0x08, 0x00, 0x00, 0xaa, 0x0c, 0x00,
                0x00, 0xaa
            ]
        );
        arm_write_word(&mut session, 0x2000_0000, 0x1122_3344);
        assert_eq!(
            arm_mem_read(&mut session, 0x2000_0000, 1),
            0x1122_3344u32.to_le_bytes().to_vec()
        );
        assert_eq!(swd_transfer(&mut session, true, true, 0, 0), 0x1234_5678);
        let asserted = session
            .exchange(ARM_TUNNEL, ARM_OP_NRESET, 0, &[1])
            .unwrap();
        assert_eq!(asserted.payload, vec![1]);
        let released = session
            .exchange(ARM_TUNNEL, ARM_OP_NRESET, 0, &[2])
            .unwrap();
        assert_eq!(released.payload, vec![0]);
        session.close();
        server.join().unwrap();
    }

    fn swd_transfer(
        session: &mut JLinkSession,
        ap: bool,
        read: bool,
        offset: u8,
        value: u32,
    ) -> u32 {
        let mut body = 4_000_000u32.to_le_bytes().to_vec();
        let flags = (offset & 0x0c) | u8::from(ap) | if read { 2 } else { 0 };
        body.extend_from_slice(&[flags, 0, 0, 0]);
        if !read {
            body.extend_from_slice(&value.to_le_bytes());
        }
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_TRANSFER_SWD, 0, &body)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        assert_eq!(reply.payload[0], 1);
        if read {
            u32::from_le_bytes(reply.payload[4..8].try_into().unwrap())
        } else {
            0
        }
    }

    fn swd_ap_access(session: &mut JLinkSession, ap: u8, read: bool, reg: u8, value: u32) -> u32 {
        swd_transfer(
            session,
            false,
            false,
            8,
            (u32::from(ap) << 24) | u32::from(reg & 0xf0),
        );
        let result = swd_transfer(session, true, read, reg & 0x0c, value);
        if read {
            swd_transfer(session, false, true, 12, 0);
            result
        } else {
            0
        }
    }

    fn swd_ap_read_memory(session: &mut JLinkSession, ap: u8, address: u32) -> u32 {
        let csw = swd_ap_access(session, ap, true, 0, 0);
        swd_ap_access(session, ap, false, 0, (csw & !0x37) | 2);
        swd_ap_access(session, ap, false, 4, address);
        let data = swd_ap_access(session, ap, true, 12, 0);
        swd_ap_access(session, ap, false, 0, csw);
        data
    }

    fn arm_mem_read(session: &mut JLinkSession, address: u32, words: u16) -> Vec<u8> {
        let mut body = 4_000_000u32.to_le_bytes().to_vec();
        body.extend_from_slice(&address.to_le_bytes());
        body.extend_from_slice(&words.to_le_bytes());
        body.extend_from_slice(&[0, 0]);
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_MEM_READ, 0, &body)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        reply.payload
    }

    fn arm_write_word(session: &mut JLinkSession, address: u32, value: u32) {
        let mut body = 4_000_000u32.to_le_bytes().to_vec();
        body.extend_from_slice(&address.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&value.to_le_bytes());
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_MEM_WRITE, 0, &body)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
    }

    /// Live smoke test against the STM32H743XI behind the configured J-Link.
    /// Run explicitly with:
    /// `PROBEX_JLINK_IP=192.168.1.34 cargo test --lib live_jlink_ip -- --ignored --nocapture`
    #[test]
    #[ignore = "requires a reachable J-Link network endpoint and an STM32H743XI target"]
    fn live_jlink_ip_stm32h743xi_probe_memory_and_registers() {
        let address = std::env::var("PROBEX_JLINK_IP").unwrap_or_else(|_| "192.168.1.34".into());
        let device = std::env::var("PROBEX_JLINK_DEVICE").unwrap_or_else(|_| "STM32H743XI".into());
        let serial = if address.trim().to_ascii_lowercase().starts_with("jlink-ip") {
            address.clone()
        } else {
            format!("JLINK-IP:{}", address.trim())
        };
        let mut session = JLinkSession::open(&serial, Some(&device), Some("Cortex-M7"))
            .expect("open J-Link network endpoint");
        let hello = session
            .exchange(CONTROL_TUNNEL, CONTROL_HELLO, 0, &[2, 2, 0, 0, 0xfc, 0x1f])
            .unwrap();
        assert_eq!(hello.status, PROBEX_STATUS_OK);
        let probe = session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &4_000_000u32.to_le_bytes())
            .unwrap();
        assert_eq!(probe.status, PROBEX_STATUS_OK);
        assert_eq!(probe.payload[0], 1);
        let dpidr = u32::from_le_bytes(probe.payload[4..8].try_into().unwrap());
        assert_eq!(dpidr & 1, 1);
        assert_ne!(dpidr, u32::MAX);
        println!("J-Link IP SWD DPIDR = 0x{dpidr:08x}");

        for (offset, value) in [(0u8, 0x1eu32), (8, 0), (4, 0x5000_0000)] {
            let mut body = 4_000_000u32.to_le_bytes().to_vec();
            body.extend_from_slice(&[offset, 0, 0, 0]);
            body.extend_from_slice(&value.to_le_bytes());
            let reply = session
                .exchange(ARM_TUNNEL, ARM_OP_TRANSFER_SWD, 0, &body)
                .unwrap();
            assert_eq!(reply.status, PROBEX_STATUS_OK);
            assert_eq!(reply.payload, vec![1]);
        }
        let mut read_ctrl = 4_000_000u32.to_le_bytes().to_vec();
        read_ctrl.extend_from_slice(&[2 | 4, 0, 0, 0]);
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_TRANSFER_SWD, 0, &read_ctrl)
            .unwrap();
        assert_eq!(reply.payload[0], 1);
        assert_eq!(reply.payload[7] & 0xa0, 0xa0);

        // Exercise the same AP2 register and memory access pattern used by
        // STM32H7xx DFP setup hooks (DFP_CheckID / DFP_DebugDeviceUnlock).
        let ap2_idr = swd_ap_access(&mut session, 2, true, 0xfc, 0);
        assert_eq!(ap2_idr, 0x5477_0002);
        let ap2_base = swd_ap_access(&mut session, 2, true, 0xf8, 0);
        println!("J-Link IP AP2 BASE = 0x{ap2_base:08x}");
        let dbgmcu_cr = swd_ap_read_memory(&mut session, 2, 0xe00e_1004);
        println!("J-Link IP AP2 DBGMCU_CR = 0x{dbgmcu_cr:08x}");
        assert_ne!(dbgmcu_cr, u32::MAX);
        swd_transfer(&mut session, false, false, 8, 0);

        let vectors = arm_mem_read(&mut session, 0x0800_0000, 4);
        assert_eq!(vectors.len(), 16);
        assert_ne!(
            u32::from_le_bytes(vectors[0..4].try_into().unwrap()),
            u32::MAX
        );
        // Exercise a full 32-word DAP batch (64 descriptors) to cover the
        // memory read chunking path.
        let vectors_extended = arm_mem_read(&mut session, 0x0800_0000, 32);
        assert_eq!(vectors_extended.len(), 128);
        assert_eq!(&vectors_extended[..16], &vectors[..]);

        let dhcsr_before = u32::from_le_bytes(
            arm_mem_read(&mut session, DHCSR, 1)[0..4]
                .try_into()
                .unwrap(),
        );
        let was_halted = dhcsr_before & (1 << 17) != 0;
        if !was_halted {
            arm_write_word(&mut session, DHCSR, 0xa05f_0003);
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                let current = u32::from_le_bytes(
                    arm_mem_read(&mut session, DHCSR, 1)[0..4]
                        .try_into()
                        .unwrap(),
                );
                if current & (1 << 17) != 0 {
                    break;
                }
                assert!(Instant::now() < deadline, "Cortex-M7 did not halt");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        let selectors = [0u8, 15, 16, 17, 18, 20];
        let mut batch = 4_000_000u32.to_le_bytes().to_vec();
        batch.push(0);
        batch.push(selectors.len() as u8);
        for selector in selectors {
            batch.extend_from_slice(&[0, selector, 0, 0, 0, 0]);
        }
        let reply = session
            .exchange(ARM_TUNNEL, ARM_OP_CORE_REGISTER_BATCH, 0, &batch)
            .unwrap();
        assert_eq!(reply.status, PROBEX_STATUS_OK);
        assert_eq!(reply.payload[0], selectors.len() as u8);
        assert!(reply.payload[1..]
            .as_chunks::<5>()
            .0
            .iter()
            .all(|item| item[0] == 0));
        let pc = u32::from_le_bytes(reply.payload[1..].get(5..9).unwrap().try_into().unwrap());
        println!("J-Link IP Cortex-M7 halted PC = 0x{pc:08x}");
        assert_ne!(pc, 0);

        if !was_halted {
            arm_write_word(&mut session, DHCSR, 0xa05f_0000 | (dhcsr_before & 0xffff));
        }
        let release = session
            .exchange(CONTROL_TUNNEL, CONTROL_RELEASE, 0, &[])
            .unwrap();
        assert_eq!(release.status, PROBEX_STATUS_OK);
    }
    struct SessionExchange<'a>(&'a mut JLinkSession);

    impl ArmExchange for SessionExchange<'_> {
        fn exchange(
            &mut self,
            tunnel: u8,
            opcode: u8,
            body: &[u8],
            _timeout_ms: u64,
        ) -> Result<ExchangeReply, String> {
            let reply = self.0.exchange(tunnel, opcode, 0, body)?;
            Ok(ExchangeReply {
                status: reply.status,
                body: reply.payload,
            })
        }
    }

    /// Runs the bundled STM32H743XIHx DFP `SetupTarget` hook (including its
    /// AP2 register/memory accesses) against the live J-Link target.
    #[test]
    #[ignore = "requires a reachable J-Link network endpoint and an STM32H743XI target"]
    fn live_jlink_ip_stm32h743xi_dfp_setup_target() {
        use probex_cortex::programmer::Progress;

        let address = std::env::var("PROBEX_JLINK_IP").unwrap_or_else(|_| "192.168.1.34".into());
        let serial = if address.trim().to_ascii_lowercase().starts_with("jlink-ip") {
            address.clone()
        } else {
            format!("JLINK-IP:{}", address.trim())
        };
        let mut session =
            JLinkSession::open(&serial, Some("STM32H743XI"), Some("Cortex-M7")).unwrap();
        let catalog = probex_cortex::Catalog::bundled();
        let device = catalog
            .devices
            .iter()
            .find(|device| device.name == "STM32H743XIHx")
            .expect("bundled STM32H743XIHx device");
        let script = device
            .default_script()
            .expect("parse bundled DFP script")
            .expect("bundled DFP script present");
        let mut arm = Arm::from_wire(
            Box::new(CortexWireBridge::new(SessionExchange(&mut session))),
            4_000_000,
            ArmLink::Swd,
            device.ap,
            None,
        );
        let mut globals = None;
        let mut progress = |_progress: Progress| {};
        let dpidr = arm
            .attach(Some(&script), &mut globals, &mut progress)
            .expect("STM32H743XIHx DFP SetupTarget");
        println!("J-Link IP STM32H743XIHx DFP SetupTarget OK, DPIDR=0x{dpidr:08x}");
        drop(arm);
        let release = session
            .exchange(CONTROL_TUNNEL, CONTROL_RELEASE, 0, &[])
            .unwrap();
        assert_eq!(release.status, PROBEX_STATUS_OK);
    }

    #[test]
    fn default_session_uses_direct_protocol_with_optional_native_flash_metadata() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream as TestTcpStream};
        use std::thread;

        fn read_n(stream: &mut TestTcpStream, n: usize) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; n];
            let mut filled = 0;
            while filled < n {
                match stream.read(&mut buf[filled..]) {
                    Ok(0) => return None,
                    Ok(k) => filled += k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
            Some(buf)
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let name = b"J-Link Direct Test";
            let mut hello = vec![0x00, 0x29, 0xa0, name.len() as u8];
            hello.extend_from_slice(name);
            stream.write_all(&hello).unwrap();
            let prefix = read_n(&mut stream, 1).unwrap();
            assert_eq!(prefix, vec![0x07], "direct TCP command prefix");
            let cmd = read_n(&mut stream, 1).unwrap();
            assert_eq!(cmd, vec![0x01], "direct CMD_VERSION query");
            let version = b"J-Link Direct 9.62";
            let mut reply = (version.len() as u16).to_le_bytes().to_vec();
            reply.extend_from_slice(version);
            stream.write_all(&reply).unwrap();
        });

        let serial = format!("JLINK-IP:127.0.0.1:{}", addr.port());
        let mut session =
            JLinkSession::open(&serial, Some("STM32F407VG"), Some("Cortex-M4")).unwrap();
        assert!(session.label().contains("J-Link Direct Test"));
        let status = session.status(1);
        assert_eq!(status.mode, "direct");
        let expected_native = !native_flash_disabled()
            && resolve_native_flash_info("STM32F407VG")
                .ok()
                .flatten()
                .is_some();
        assert_eq!(status.native_flash, expected_native);
        if expected_native {
            assert_eq!(status.device.as_deref(), Some("STM32F407VG"));
            assert!(status
                .flash_areas
                .iter()
                .any(|(addr, _)| *addr == 0x0800_0000));
        }
        session.close();
        server.join().unwrap();
    }

    #[test]
    fn legacy_tcp_framed_protocol_supports_version_handshake() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream as TestTcpStream};
        use std::thread;

        fn read_n(stream: &mut TestTcpStream, n: usize) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; n];
            let mut filled = 0;
            while filled < n {
                match stream.read(&mut buf[filled..]) {
                    Ok(0) => return None,
                    Ok(k) => filled += k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
            Some(buf)
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let name = b"J-Link Legacy";
            // Protocol version 4.0.0 (40000) selects the legacy framed mode.
            let mut hello = vec![0x00, 0x40, 0x9c, name.len() as u8];
            hello.extend_from_slice(name);
            stream.write_all(&hello).unwrap();

            let write_read = read_n(&mut stream, 6).unwrap();
            assert_eq!(write_read[..5], [0x03, 0x01, 0x00, 0x02, 0x00]);
            assert_eq!(write_read[5], 0xfe); // xor_chain([0x01])
            let version = b"Legacy 1.0";
            let len_plain = (version.len() as u16).to_le_bytes();
            let mut reply = 2u16.to_le_bytes().to_vec();
            reply.extend_from_slice(&xor_chain_encode(&len_plain));
            stream.write_all(&reply).unwrap();

            let read_request = read_n(&mut stream, 3).unwrap();
            assert_eq!(read_request, vec![0x01, version.len() as u8, 0x00]);
            let mut reply = (version.len() as u16).to_le_bytes().to_vec();
            reply.extend_from_slice(&xor_chain_encode(version));
            stream.write_all(&reply).unwrap();
        });

        let serial = format!("JLINK-IP:127.0.0.1:{}", addr.port());
        let mut session =
            JLinkSession::open_direct(&serial, Some("STM32F407VG"), Some("Cortex-M4")).unwrap();
        assert!(session.label().contains("J-Link Legacy"));
        session.close();
        server.join().unwrap();
    }

    #[test]
    fn native_flash_range_validation_happens_before_probe_handover() {
        let mut session = session();
        session.native_flash = Some(NativeFlashInfo {
            device_name: "STM32F407VG".into(),
            flash_areas: vec![(0x0800_0000, 0x0008_0000)],
        });
        let status = session.status(7);
        assert_eq!(status.mode, "direct");
        assert!(status.native_flash);
        assert_eq!(status.device.as_deref(), Some("STM32F407VG"));
        assert_eq!(status.flash_areas, vec![(0x0800_0000, 0x0008_0000)]);
        session
            .exchange(ARM_TUNNEL, ARM_OP_PROBE_SWD, 0, &4_000_000u32.to_le_bytes())
            .unwrap();
        let error = session
            .program_flash(&[(0x2000_0000, vec![0x11, 0x22, 0x33, 0x44])], false)
            .unwrap_err();
        assert!(error.contains("不在 J-Link 器件库定义的 Flash 区域内"));
        assert_eq!(session.connected_interface, Some(JLinkInterface::Swd));
    }
}

#[cfg(test)]
mod native_flash_tests {
    use super::*;

    #[test]
    fn bundled_library_loads_and_resolves_flash_areas() {
        let Some(path) = locate_jlink_library() else {
            return;
        };
        let library = match unsafe { Library::new(&path) } {
            Ok(library) => library,
            Err(error) => panic!("failed to load {}: {error}", path.display()),
        };
        let api = JLinkApi::load(&library).expect("J-Link API symbols");
        assert!(unsafe { (api.get_dll_version)() } >= 70000);
        let name = CString::new("STM32F407VG").unwrap();
        let index = unsafe { (api.device_get_index)(name.as_ptr()) };
        assert!(index > 0);
        let mut info = JLinkDeviceInfo::default();
        assert_eq!(unsafe { (api.device_get_info)(index, &mut info) }, 0);
        let areas: Vec<(u32, u32)> = info
            .flash_areas
            .iter()
            .filter(|area| area.size > 0)
            .map(|area| (area.addr, area.size))
            .collect();
        assert!(areas
            .iter()
            .any(|(addr, size)| *addr == 0x0800_0000 && *size >= 0x0008_0000));
    }

    #[test]
    fn flash_port_selects_known_device_without_opening_probe() {
        let Some(port) =
            SeggerFlashPort::try_new(&JLinkEndpoint::Usb(123_456), "STM32F407VG", "Cortex-M4")
                .expect("try_new")
        else {
            return;
        };
        assert_eq!(port.driver(), "segger-native-flash");
        assert!(port.native_flash());
        assert!(port
            .native_flash_areas()
            .iter()
            .any(|(addr, _)| *addr == 0x0800_0000));
        let unknown =
            SeggerFlashPort::try_new(&JLinkEndpoint::Usb(123_456), "NoSuchChipXYZ", "Cortex-M4")
                .expect("try_new unknown");
        assert!(unknown.is_none());
    }
}
