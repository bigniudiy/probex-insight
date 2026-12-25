// SPDX-License-Identifier: BSD-3-Clause
import { findChipById } from './chipDatabase';
import { importedCortexTarget } from './cortexPackRegistry';

export interface JLinkTargetHints {
  deviceName?: string;
  coreName?: string;
}

/**
 * Derives conservative J-Link target hints from the selected target.
 * The direct-protocol backend does not use SEGGER's device database; these
 * hints are passed through for compatibility and future device-specific
 * setup, while generic Cortex-M SWD bring-up works without them.
 */
export function jlinkTargetHints(chipId: string | undefined): JLinkTargetHints {
  if (!chipId) return {};
  const imported = importedCortexTarget(chipId);
  if (imported) {
    return {
      deviceName: imported.device.name,
      coreName: genericCortexName(imported.device.core),
    };
  }
  const chip = findChipById(chipId);
  if (!chip) return {};
  return {
    deviceName: chip.name,
    coreName: genericCortexName(chip.core),
  };
}

function genericCortexName(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const match = /cortex-m\d+\+?/i.exec(value);
  if (!match) return undefined;
  const [, number] = match[0].toLowerCase().split('-m');
  return `Cortex-M${number}`;
}


export interface JLinkNetworkEndpoint {
  host: string;
  port: number;
  serial: string;
  display: string;
}

const JLINK_NETWORK_STORAGE_KEY = 'probex.jlink.network.v1';
const JLINK_DEFAULT_PORT = 19020;

function formatEndpointSerial(host: string, port: number): string {
  return host.includes(':') ? `JLINK-IP:[${host}]:${port}` : `JLINK-IP:${host}:${port}`;
}

/** Parses a user-supplied J-Link network address and normalizes its stable serial key. */
export function parseJLinkNetworkEndpoint(input: string): JLinkNetworkEndpoint | null {
  let text = input.trim();
  if (!text) return null;
  if (/^jlink-ip[:@]/i.test(text)) text = text.slice(9).trim();
  if (!text) return null;
  let host: string;
  let port = JLINK_DEFAULT_PORT;
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close < 0) return null;
    host = text.slice(1, close).trim();
    const suffix = text.slice(close + 1);
    if (suffix) {
      if (!suffix.startsWith(':')) return null;
      if (!/^\d+$/.test(suffix.slice(1))) return null;
      port = Number(suffix.slice(1));
    }
  } else if (text.split(':').length === 2) {
    const [rawHost, rawPort] = text.split(':');
    host = rawHost!.trim();
    if (!rawPort || !/^\d+$/.test(rawPort)) return null;
    port = Number(rawPort);
  } else {
    host = text;
  }
  if (!host || /\s/.test(host) || host.includes('/') || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  const serial = formatEndpointSerial(host, port);
  return {
    host,
    port,
    serial,
    display: port === JLINK_DEFAULT_PORT ? host : `${host}:${port}`,
  };
}

/** Network endpoints remembered in this browser profile; only Tauri lists them. */
export function jlinkNetworkEndpoints(): JLinkNetworkEndpoint[] {
  if (typeof localStorage === 'undefined') return [];
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(JLINK_NETWORK_STORAGE_KEY) ?? '[]');
    if (!Array.isArray(parsed)) return [];
    const result: JLinkNetworkEndpoint[] = [];
    const seen = new Set<string>();
    for (const item of parsed) {
      if (typeof item !== 'string') continue;
      const endpoint = parseJLinkNetworkEndpoint(item);
      if (endpoint && !seen.has(endpoint.serial)) {
        seen.add(endpoint.serial);
        result.push(endpoint);
      }
    }
    return result;
  } catch {
    return [];
  }
}

export function addJLinkNetworkEndpoint(input: string): JLinkNetworkEndpoint {
  const endpoint = parseJLinkNetworkEndpoint(input);
  if (!endpoint) {
    throw Error('无效的 J-Link 网络地址，示例：192.168.1.34 或 host:19020');
  }
  const list = jlinkNetworkEndpoints();
  if (!list.some(item => item.serial === endpoint.serial)) {
    list.push(endpoint);
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(JLINK_NETWORK_STORAGE_KEY, JSON.stringify(list.map(item => item.serial)));
      } catch {
        // Session-only endpoint when storage is unavailable.
      }
    }
  }
  return endpoint;
}

export function removeJLinkNetworkEndpoint(serial: string): void {
  if (typeof localStorage === 'undefined') return;
  const remaining = jlinkNetworkEndpoints().filter(item => item.serial !== serial);
  try {
    localStorage.setItem(JLINK_NETWORK_STORAGE_KEY, JSON.stringify(remaining.map(item => item.serial)));
  } catch {
    // Ignore unavailable storage; discovery will fall back to the session list.
  }
}

export interface JLinkNativeStatus {
  sessionId: number;
  mode: string;
  nativeFlash: boolean;
  device: string | null;
  flashAreas: [number, number][];
}

export interface JLinkNativeProgramRequest {
  sessionId: number;
  segments: Array<{ address: number; data: number[] }>;
  verify: boolean;
}

export interface JLinkNativeProgramResult {
  bytes: number;
  verified: boolean;
  device: string | null;
}

interface JLinkInvokeInternals {
  invoke<T>(command: string, args?: Record<string, unknown>): Promise<T>;
}

function invokeJLink<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const scope = globalThis as {
    __TAURI_INTERNALS__?: JLinkInvokeInternals;
    window?: { __TAURI_INTERNALS__?: JLinkInvokeInternals };
  };
  const internals = scope.__TAURI_INTERNALS__ ?? scope.window?.__TAURI_INTERNALS__;
  if (!internals?.invoke) {
    return Promise.reject(new Error('J-Link 原版下载算法仅在 Desktop 版可用'));
  }
  return internals.invoke<T>(command, args);
}

/** Reports whether the direct J-Link session can hand Flash operations to SEGGER's bundled engine. */
export function jlinkNativeStatus(sessionId: number): Promise<JLinkNativeStatus> {
  return invokeJLink<JLinkNativeStatus>('probex_jlink_status', { sessionId });
}

/** Temporarily hands Flash programming to SEGGER's bundled device database and download algorithm. */
export function jlinkProgramNative(
  request: JLinkNativeProgramRequest,
): Promise<JLinkNativeProgramResult> {
  return invokeJLink<JLinkNativeProgramResult>('probex_jlink_program', { request });
}

/** Temporarily hands chip erase to SEGGER's bundled device database and engine. */
export function jlinkEraseChip(sessionId: number): Promise<void> {
  return invokeJLink<void>('probex_jlink_erase_chip', { sessionId });
}
