// SPDX-License-Identifier: BSD-3-Clause
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  addJLinkNetworkEndpoint,
  jlinkEraseChip,
  jlinkNativeStatus,
  jlinkNetworkEndpoints,
  jlinkProgramNative,
  jlinkTargetHints,
  parseJLinkNetworkEndpoint,
  removeJLinkNetworkEndpoint,
} from '../src/engine/jlinkTarget';
import { listProbeXUsbDevices } from '../src/engine/transport/webUsb';
import { ProbeXTauriUsbTransport } from '../src/engine/transport/tauriUsb';
import { PeriodicCapture } from '../src/engine/session/capture';
import { ProbeXDebugTransportKind } from '../src/engine/protocol/frame';
import type { ProbeXDiscoveredSession } from '../src/engine/probeTypes';

type Invoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

function withDesktopInvoke<T>(invoke: Invoke, run: () => Promise<T>): Promise<T> {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { __TAURI_INTERNALS__: { invoke } },
  });
  return run().finally(() => {
    if (previous) Object.defineProperty(globalThis, 'window', previous);
    else Reflect.deleteProperty(globalThis, 'window');
  });
}

test('J-Link target hints use exact device names and conservative Cortex-M fallbacks', () => {
  assert.deepEqual(jlinkTargetHints('stm32f407vg'), {
    deviceName: 'STM32F407VG',
    coreName: 'Cortex-M4',
  });
  assert.deepEqual(jlinkTargetHints('stm32u575ri'), {
    deviceName: 'STM32U575RI',
    coreName: 'Cortex-M33',
  });
  assert.deepEqual(jlinkTargetHints(''), {});
});

test('probe discovery exposes installed J-Link probes alongside ProbeX probes', async () => {
  const seen: string[] = [];
  const invoke: Invoke = async (command) => {
    seen.push(command);
    if (command === 'probex_v2_list_devices') {
      return [{
        vid: 0x34b7,
        pid: 0x8003,
        serial_number: 'OB-001',
        product_name: 'ProbeX OB',
        manufacturer_name: 'ProbeX',
      }];
    }
    if (command === 'probex_jlink_list_devices') {
      return [{
        serial_number: 'JLINK-123456',
        product_name: 'SEGGER J-Link',
        manufacturer_name: 'SEGGER',
        firmware_version: '9.62.0',
      }];
    }
    throw Error(`unexpected command ${command}`);
  };
  const devices = await withDesktopInvoke(invoke, () => listProbeXUsbDevices());
  assert.deepEqual(seen, ['probex_v2_list_devices', 'probex_jlink_list_devices']);
  assert.deepEqual(
    devices.map((device) => [device.source, device.serialNumber, device.productName]),
    [
      ['tauri-usb', 'OB-001', 'ProbeX OB'],
      ['jlink-usb', 'JLINK-123456', 'SEGGER J-Link'],
    ],
  );
});

test('missing J-Link software does not hide ProbeX probes', async () => {
  const invoke: Invoke = async (command) => {
    if (command === 'probex_v2_list_devices') {
      return [{
        vid: 0x34b7,
        pid: 0x8003,
        serial_number: 'OB-002',
        product_name: 'ProbeX OB',
        manufacturer_name: 'ProbeX',
      }];
    }
    throw Error('J-Link library unavailable');
  };
  const devices = await withDesktopInvoke(invoke, () => listProbeXUsbDevices());
  assert.deepEqual(devices.map((device) => [device.source, device.serialNumber]), [
    ['tauri-usb', 'OB-002'],
  ]);
});

test('desktop transport opens a J-Link probe with target hints and keeps normal session RPCs', async () => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const calls: Array<{ command: string; args: Record<string, unknown> | undefined }> = [];
  let callback = 0;
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: {
      __TAURI_INTERNALS__: {
        transformCallback: () => ++callback,
        unregisterCallback: () => {},
        invoke: async (command: string, args?: Record<string, unknown>) => {
          calls.push({ command, args });
          if (command === 'probex_jlink_open') return ['J-Link [SN:123456]', 77];
          if (command === 'probex_v2_close') return null;
          throw Error(`unexpected command ${command}`);
        },
      },
    },
  });
  try {
    const transport = new ProbeXTauriUsbTransport('JLINK-123456', 'jlink-usb', {
      deviceName: 'STM32F407VG',
      coreName: 'Cortex-M4',
    });
    await transport.open(() => {}, () => assert.fail('unexpected close'));
    assert.equal(transport.isOpen(), true);
    assert.match(transport.label, /J-Link/);
    assert.deepEqual(calls[0]?.command, 'probex_jlink_open');
    assert.equal(calls[0]?.args?.serialNumber, 'JLINK-123456');
    assert.equal(calls[0]?.args?.deviceName, 'STM32F407VG');
    assert.equal(calls[0]?.args?.coreName, 'Cortex-M4');
    assert.equal(calls[0]?.args?.vid, undefined);
    await transport.close();
    assert.equal(calls.at(-1)?.command, 'probex_v2_close');
  } finally {
    if (previous) Object.defineProperty(globalThis, 'window', previous);
    else Reflect.deleteProperty(globalThis, 'window');
  }
});

test('J-Link network addresses normalize host, port and stable serial', () => {
  assert.deepEqual(parseJLinkNetworkEndpoint('192.168.1.34'), {
    host: '192.168.1.34',
    port: 19020,
    serial: 'JLINK-IP:192.168.1.34:19020',
    display: '192.168.1.34',
  });
  assert.deepEqual(parseJLinkNetworkEndpoint('192.168.1.34:19021'), {
    host: '192.168.1.34',
    port: 19021,
    serial: 'JLINK-IP:192.168.1.34:19021',
    display: '192.168.1.34:19021',
  });
  assert.equal(parseJLinkNetworkEndpoint('JLINK-IP:192.168.1.34:19020')?.serial, 'JLINK-IP:192.168.1.34:19020');
  assert.equal(parseJLinkNetworkEndpoint(''), null);
  assert.equal(parseJLinkNetworkEndpoint('192.168.1.34:0'), null);
  assert.equal(parseJLinkNetworkEndpoint('host name'), null);
});

test('remembered J-Link network endpoints appear in native probe discovery', async () => {
  const storage = new Map<string, string>();
  const previousStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    },
  });
  try {
    const added = addJLinkNetworkEndpoint('192.168.1.34:19021');
    assert.equal(added.serial, 'JLINK-IP:192.168.1.34:19021');
    assert.deepEqual(jlinkNetworkEndpoints().map((item) => item.serial), [added.serial]);
    const invoke: Invoke = async (command) => {
      if (command === 'probex_v2_list_devices') return [];
      if (command === 'probex_jlink_list_devices') return [];
      throw Error(`unexpected command ${command}`);
    };
    const devices = await withDesktopInvoke(invoke, () => listProbeXUsbDevices());
    assert.deepEqual(
      devices.map((device) => [device.source, device.serialNumber, device.productName]),
      [['jlink-usb', added.serial, 'SEGGER J-Link (IP 192.168.1.34)']],
    );
    removeJLinkNetworkEndpoint(added.serial);
    assert.deepEqual(jlinkNetworkEndpoints(), []);
  } finally {
    if (previousStorage) Object.defineProperty(globalThis, 'localStorage', previousStorage);
    else Reflect.deleteProperty(globalThis, 'localStorage');
  }
});

test('J-Link ARM SignalWave uses host MEM_READ polling instead of STRICT_DUMP', async () => {
  let session: ProbeXDiscoveredSession = {
    link: 'tauri-usb',
    deviceLabel: 'J-Link',
    hello: { major: 2, minor: 0, options: 0, probePayloadMax: 8180, nonce: 0, timebaseHz: 1_000_000 },
    firmware: {
      format: 1,
      profileId: 7,
      profileName: 'SEGGER J-Link',
      version: '9.62.0',
      gitSha: '',
      buildUtc: '',
    },
    tunnels: [],
    limits: { reqMax: 8180, respMax: 8180, maxInFlight: 1, recommendedQueueDepth: 1 },
    transports: [],
    electricalCaps: null,
    electricalStatus: null,
    nativeCaps: null,
    activeTransport: {
      kind: ProbeXDebugTransportKind.ArmSwd,
      name: 'SWD',
      arch: 'ARM_CORTEX_M',
      clockHz: 10_000_000,
      generation: 0,
      idcodeOrDpidr: 0x6ba02477,
    },
    streaming: false,
    streamSamplesRx: 0,
  };
  let reads = 0;
  const batches: Array<{ arch: string; records: number }> = [];
  let requestedFrames = 0;
  const client = {
    targetId: 'pack:stm32h743xihx',
    getActiveCoreIndex: () => 0,
    getSession: () => session,
    isWireLoggingEnabled: () => false,
    cancelMonitor: () => {},
    request: async () => {
      requestedFrames++;
      throw Error('STRICT_DUMP must not be requested for J-Link');
    },
    readMemory: async (_address: number, length: number) => {
      reads++;
      return new Uint8Array(length).fill(reads & 0xff);
    },
  } as unknown as ConstructorParameters<typeof PeriodicCapture>[0];
  const transport = {
    linkKind: 'tauri-usb',
    label: 'J-Link',
    open: async () => {},
    sendFrame: async () => { requestedFrames++; },
    close: async () => {},
    isOpen: () => true,
  } as unknown as ConstructorParameters<typeof PeriodicCapture>[1];
  const callbacks = {
    onSessionUpdate: () => {},
    onPeriodicBatch: (batch: { arch: string; records: unknown[] }) => {
      batches.push({ arch: batch.arch, records: batch.records.length });
    },
    onWireLog: () => {},
    onMetricsDelta: () => {},
    onSamplingError: () => {},
  } as unknown as ConstructorParameters<typeof PeriodicCapture>[2];
  const capture = new PeriodicCapture(
    client,
    transport,
    callbacks,
    (value) => { session = value as typeof session; },
    () => 7,
    (address) => address,
  );

  await capture.startPeriodicSampling([{ addr: 0x2000_0000, bytes: 4 }], 50, 16, true);
  assert.equal(session.sampleSource, 'host');
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.ok(batches.length > 0);
  assert.equal(batches[0]?.arch, 'ARM_CORTEX_M');
  assert.equal(batches[0]?.records, 1);
  await capture.stopPeriodicSampling();
  assert.equal(session.streaming, false);
  assert.equal(requestedFrames, 0);
  assert.ok(reads >= batches.length);
});

test('J-Link native Flash helpers invoke the Tauri DLL commands', async () => {
  const calls: Array<{ command: string; args: Record<string, unknown> | undefined }> = [];
  const invoke: Invoke = async (command, args) => {
    calls.push({ command, args });
    if (command === 'probex_jlink_status') {
      return {
        sessionId: 5,
        mode: 'direct',
        nativeFlash: true,
        device: 'STM32F407VG',
        flashAreas: [[0x08000000, 0x00080000]],
      };
    }
    if (command === 'probex_jlink_program') {
      return { bytes: 4, verified: true, device: 'STM32F407VG' };
    }
    if (command === 'probex_jlink_erase_chip') return null;
    throw Error(`unexpected command ${command}`);
  };
  await withDesktopInvoke(invoke, async () => {
    const status = await jlinkNativeStatus(5);
    assert.equal(status.nativeFlash, true);
    assert.equal(status.device, 'STM32F407VG');
    const result = await jlinkProgramNative({
      sessionId: 5,
      segments: [{ address: 0x08000000, data: [0x11, 0x22, 0x33, 0x44] }],
      verify: true,
    });
    assert.equal(result.verified, true);
    await jlinkEraseChip(5);
  });
  assert.deepEqual(
    calls.map((call) => call.command),
    ['probex_jlink_status', 'probex_jlink_program', 'probex_jlink_erase_chip'],
  );
  assert.deepEqual(calls[0]?.args, { sessionId: 5 });
  assert.deepEqual(calls[1]?.args, {
    request: {
      sessionId: 5,
      segments: [{ address: 0x08000000, data: [0x11, 0x22, 0x33, 0x44] }],
      verify: true,
    },
  });
  assert.deepEqual(calls[2]?.args, { sessionId: 5 });
});
