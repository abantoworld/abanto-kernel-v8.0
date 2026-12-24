import {
  AfsSnapshot,
  CatalogPackage,
  OsSystemState,
  VfsNode,
} from './types';

export const AFS_ONLY_REQUIRED_ERR_MSG =
  "[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.";

export function pseudoHash(input: string, len = 16): string {
  let h1 = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  for (let i = 0; i < input.length; i++) {
    h1 ^= BigInt(input.charCodeAt(i));
    h1 = (h1 * prime) & 0xffffffffffffffffn;
  }
  const hex = h1.toString(16).padStart(16, '0');
  return (hex + hex).slice(0, len);
}

export function normalizeUri(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === 'abanto://' || trimmed === 'usb0://') return trimmed;
  return trimmed.replace(/\/+$/, '');
}

export function validateAbantoUri(raw: string): { ok: true; uri: string } | { ok: false; error: string } {
  const uri = normalizeUri(raw);
  if (!uri) {
    return { ok: false, error: '[ERROR] Empty URI: only \'abanto://\' and \'usb0://\' URIs are allowed.' };
  }
  if (!uri.startsWith('abanto://') && !uri.startsWith('usb0://')) {
    return {
      ok: false,
      error: `[ERROR] Invalid URI scheme '${uri}': only 'abanto://' and 'usb0://' URIs are allowed.`,
    };
  }
  if (uri.includes('..') || uri.includes('\\')) {
    return {
      ok: false,
      error: `[ERROR] Invalid path '${uri}': traversal or backslashes prohibited.`,
    };
  }
  return { ok: true, uri };
}

export function getParentAndName(uri: string): { parentUri: string; name: string } {
  if (uri === 'abanto://') return { parentUri: 'abanto://', name: 'abanto://' };
  if (uri === 'usb0://') return { parentUri: 'usb0://', name: 'usb0://' };
  const scheme = uri.startsWith('usb0://') ? 'usb0://' : 'abanto://';
  const rest = uri.slice(scheme.length);
  const idx = rest.lastIndexOf('/');
  if (idx === -1) {
    return { parentUri: scheme, name: rest };
  }
  return {
    parentUri: scheme + rest.slice(0, idx),
    name: rest.slice(idx + 1),
  };
}

function makeNode(
  uri: string,
  kind: 'dir' | 'file',
  content = '',
  epoch = 1,
  aeadEncrypted = true,
): VfsNode {
  const { parentUri, name } = getParentAndName(uri);
  const sizeBytes = kind === 'dir' ? 0 : content.length;
  return {
    uri,
    name,
    parentUri,
    kind,
    content,
    sizeBytes,
    merkleSha3: pseudoHash(`${uri}:${content}:${epoch}`, 32),
    aeadEncrypted,
    epoch,
    modifiedAt: '2426-01-01T00:00:00Z',
  };
}

const INITIAL_CATALOG: CatalogPackage[] = [
  {
    name: 'abantofs',
    kind: 'ADM8',
    id: 200,
    rev: '24.0',
    sizeBytes: 33133,
    uri: 'abanto://samples/abantofs.adm',
    category: 'system/drivers',
    pci: '00:04.0',
    irq: 11,
    description: 'AFS-ULTIMA 10-subsystem CoW FS driver (ChaCha20-Poly1305, SHA3-256 Merkle, DME2, RS(512,480))',
    fnv64: '0x7a9c114e22b09801',
  },
  {
    name: 'abantofs',
    kind: 'ADM8',
    id: 200,
    rev: '25.0',
    sizeBytes: 34816,
    uri: 'usb0://abantofs_v25.adm',
    category: 'usb0',
    pci: '00:04.0',
    irq: 11,
    description: 'AFS-ULTIMA v25 hot-swap live upgrade (zero-downtime VFS state preservation)',
    fnv64: '0x8b2d4491c031ff12',
  },
  {
    name: 'ata_ahci',
    kind: 'ADM8',
    id: 210,
    rev: '1.0',
    sizeBytes: 20728,
    uri: 'abanto://samples/ata_ahci.adm',
    category: 'system/drivers',
    pci: '00:1f.2',
    irq: 14,
    description: 'SATA/AHCI 4Kn DMA controller driver',
    fnv64: '0x3c118902ab457701',
  },
  {
    name: 'acpi_power',
    kind: 'ADM8',
    id: 211,
    rev: '1.0',
    sizeBytes: 9228,
    uri: 'abanto://samples/acpi_power.adm',
    category: 'system/drivers',
    pci: '00:01.3',
    irq: 9,
    description: 'ACPI S1/S3/S5 Power Control & Thermal Management driver',
    fnv64: '0x4d829011ef23008a',
  },
  {
    name: 'netstack',
    kind: 'ADM8',
    id: 212,
    rev: '1.0',
    sizeBytes: 37014,
    uri: 'abanto://samples/netstack.adm',
    category: 'system/drivers',
    pci: '00:03.0',
    irq: 10,
    description: 'Ring-3 TCP/IP, BBR congestion control, TLS 1.3 ChaCha20 & 0xAB80 Mesh stack',
    fnv64: '0x99201b7e4412cc09',
  },
  {
    name: 'ps2_mouse',
    kind: 'ADM8',
    id: 213,
    rev: '1.0',
    sizeBytes: 14331,
    uri: 'abanto://samples/ps2_mouse.adm',
    category: 'system/drivers',
    pci: '00:01.0',
    irq: 12,
    description: 'i8042 PS/2 Mouse & Touchpad IRQ12 Ring-3 driver',
    fnv64: '0x1a098874bc112033',
  },
  {
    name: 'usb_xhci_hid',
    kind: 'ADM8',
    id: 214,
    rev: '1.0',
    sizeBytes: 49777,
    uri: 'abanto://samples/usb_xhci_hid.adm',
    category: 'system/drivers',
    pci: '00:05.0',
    irq: 16,
    description: 'USB 3.0 xHCI HID Relative + Absolute Tablet Ring-3 driver',
    fnv64: '0x5f339812da004190',
  },
  {
    name: 'audio',
    kind: 'ADM8',
    id: 101,
    rev: '1.0',
    sizeBytes: 2659,
    uri: 'abanto://samples/audio.adm',
    category: 'samples',
    pci: '00:1b.0',
    irq: 11,
    description: 'Intel HDA PCIe/DMA audio driver (v1)',
    fnv64: '0x2b109988332145aa',
  },
  {
    name: 'audio',
    kind: 'ADM8',
    id: 101,
    rev: '2.0',
    sizeBytes: 3104,
    uri: 'usb0://audio_v2.adm',
    category: 'usb0',
    pci: '00:1b.0',
    irq: 11,
    description: 'Intel HDA PCIe/DMA low-latency hot-swap audio driver (v2)',
    fnv64: '0x2b109988332145bb',
  },
  {
    name: 'videoplayer',
    kind: 'AEP8',
    id: 201,
    rev: '1.0',
    sizeBytes: 4836,
    uri: 'abanto://samples/videoplayer.aep',
    category: 'apps',
    description: 'Zero-HW sandboxed media player over AsutraCommandRing',
    fnv64: '0x6e00129944ab7711',
  },
  {
    name: 'firefox',
    kind: 'AEP8',
    id: 202,
    rev: '1.0',
    sizeBytes: 4793,
    uri: 'abanto://samples/firefox.aep',
    category: 'apps',
    description: 'Zero-HW sandboxed browser shell (Heap + AFS + AsutraCommandRing)',
    fnv64: '0x7c11234455bc8822',
  },
  {
    name: 'chrome',
    kind: 'AEP8',
    id: 203,
    rev: '1.0',
    sizeBytes: 18432,
    uri: 'abanto://samples/chrome.aep',
    category: 'apps',
    description: 'Zero-HW HTML/CSS/JS DOM browser app with isolated appdata sandbox',
    fnv64: '0x8d22345566cd9933',
  },
  {
    name: 'keyboard',
    kind: 'AEP8',
    id: 204,
    rev: '1.0',
    sizeBytes: 15648,
    uri: 'abanto://samples/keyboard.aep',
    category: 'apps',
    description: 'Zero-HW On-Screen Keyboard sending events via AsutraInputRing',
    fnv64: '0x9e33456677deaa44',
  },
];

export function createInitialOsState(): OsSystemState {
  const vfsEntries: VfsNode[] = [
    makeNode('abanto://', 'dir'),
    makeNode('abanto://samples', 'dir'),
    makeNode('abanto://system', 'dir'),
    makeNode('abanto://system/drivers', 'dir'),
    makeNode('abanto://apps', 'dir'),
    makeNode('abanto://users', 'dir'),
    makeNode('abanto://users/appdata', 'dir'),
    makeNode('abanto://users/appdata/chrome', 'dir'),
    makeNode('abanto://users/appdata/firefox', 'dir'),
    makeNode('abanto://updates', 'dir'),
    makeNode('abanto://docs', 'dir'),
    makeNode('usb0://', 'dir', '', 1, false),

    // Samples
    ...INITIAL_CATALOG.filter((p) => p.uri.startsWith('abanto://samples/')).map((p) =>
      makeNode(
        p.uri,
        'file',
        `[${p.kind} BINARY HEADER]\nmagic=${p.kind}\nid=${p.id}\nrev=${p.rev}\nfnv64=${p.fnv64}\ndesc=${p.description}\n`,
      ),
    ),

    // Installed system drivers
    makeNode(
      'abanto://system/drivers/abantofs.adm',
      'file',
      '[ADM8] abantofs.adm v24.0 | AFS-ULTIMA 10-subsystem Ring-3 FS Driver | AEAD=ChaCha20-Poly1305',
    ),
    makeNode(
      'abanto://system/drivers/ata_ahci.adm',
      'file',
      '[ADM8] ata_ahci.adm v1.0 | PCI 00:1f.2 IRQ14 DMA Driver',
    ),
    makeNode(
      'abanto://system/drivers/acpi_power.adm',
      'file',
      '[ADM8] acpi_power.adm v1.0 | ACPI Power State S1/S3/S5 Driver',
    ),
    makeNode(
      'abanto://system/drivers/netstack.adm',
      'file',
      '[ADM8] netstack.adm v1.0 | BBR + TLS 1.3 ChaCha20 + 0xAB80 Mesh',
    ),
    makeNode(
      'abanto://system/drivers/ps2_mouse.adm',
      'file',
      '[ADM8] ps2_mouse.adm v1.0 | i8042 IRQ12 Input Driver',
    ),
    makeNode(
      'abanto://system/drivers/usb_xhci_hid.adm',
      'file',
      '[ADM8] usb_xhci_hid.adm v1.0 | USB 3.0 xHCI HID Tablet Driver',
    ),

    // Installed AEP8 apps
    makeNode(
      'abanto://apps/chrome.aep',
      'file',
      '[AEP8] chrome.aep v1.0 | Zero-HW Sandbox (Heap + AFS + AsutraCommandRing)',
    ),
    makeNode(
      'abanto://apps/firefox.aep',
      'file',
      '[AEP8] firefox.aep v1.0 | Zero-HW Sandbox (Heap + AFS + AsutraCommandRing)',
    ),
    makeNode(
      'abanto://apps/videoplayer.aep',
      'file',
      '[AEP8] videoplayer.aep v1.0 | Zero-HW Sandbox (Heap + AFS + AsutraCommandRing)',
    ),
    makeNode(
      'abanto://apps/keyboard.aep',
      'file',
      '[AEP8] keyboard.aep v1.0 | Zero-HW Sandbox (Heap + AFS + AsutraInputRing)',
    ),

    // Sandbox appdata
    makeNode(
      'abanto://users/appdata/chrome/bookmarks.dat',
      'file',
      'abanto://mesh.local/v8 | ABANTO Kernel Mesh Portal\nabanto://system/drivers | Ring-3 Driver Registry\n',
    ),
    makeNode(
      'abanto://users/appdata/firefox/session.dat',
      'file',
      'home=abanto://mesh.local/v8\nsandbox=zero-hw\n',
    ),
    makeNode(
      'abanto://docs/README.txt',
      'file',
      'ABANTO-KERNEL v8.0 — Formally Verified Hybrid OS\nRing-0: abanto-kernel.akb (AKB8)\nRing-3 OS: abanto-os.aos (AOS8)\nRing-3 UI: asutra-gui.aui (AUI8)\nFS: AFS-ULTIMA 0xAF240001 (Horizon 2426)\n',
    ),

    // USB0 hot-swap drive
    makeNode(
      'usb0://abantofs_v25.adm',
      'file',
      '[ADM8] abantofs_v25.adm v25.0 | Hot-swap AFS-ULTIMA upgrade with zero reboot',
      1,
      false,
    ),
    makeNode(
      'usb0://audio_v2.adm',
      'file',
      '[ADM8] audio_v2.adm v2.0 | Low-latency PCIe HDA audio driver',
      1,
      false,
    ),
  ];

  const vfs: Record<string, VfsNode> = {};
  for (const node of vfsEntries) {
    vfs[node.uri] = node;
  }

  const initialSnapshot: AfsSnapshot = {
    epoch: 1,
    name: 'genesis-boot',
    createdAt: '2426-01-01T00:00:00Z',
    nodeCount: Object.keys(vfs).length,
    merkleRoot: pseudoHash('genesis-boot-1', 32),
    vfsCopy: structuredClone(vfs),
  };

  return {
    bootTimeMs: Date.now(),
    powerState: 'running',
    fsDriverVersion: 'v24',
    epoch: 1,
    disks: {
      nvme0: {
        id: 'nvme0',
        label: 'NVMe0 Primary (ABANTO-AFS24)',
        sizeGiB: 128,
        afsFormatted: true,
        superblockCopies: 3,
        ceDescriptorCopies: 3,
        magic: '0xAF240001',
        horizonYear: 2426,
        osInstalled: true,
      },
      nvme1: {
        id: 'nvme1',
        label: 'NVMe1 Secondary (Raw Unformatted)',
        sizeGiB: 256,
        afsFormatted: false,
        superblockCopies: 0,
        ceDescriptorCopies: 0,
        magic: '0x00000000',
        horizonYear: 0,
        osInstalled: false,
      },
    },
    drivers: [
      {
        slot: 1,
        id: 200,
        name: 'abantofs.adm',
        rev: '24.0',
        pci: '00:04.0',
        memKiB: 128,
        irq: 11,
        state: 'ACTIVE',
        uri: 'abanto://system/drivers/abantofs.adm',
        capabilities: ['BlockIoOps', 'FsVfsEndpoint', 'DmaRing', 'IrqChannel'],
        fnv64: '0x7a9c114e22b09801',
      },
      {
        slot: 2,
        id: 210,
        name: 'ata_ahci.adm',
        rev: '1.0',
        pci: '00:1f.2',
        memKiB: 64,
        irq: 14,
        state: 'ACTIVE',
        uri: 'abanto://system/drivers/ata_ahci.adm',
        capabilities: ['PciDeviceBar', 'DmaRing', 'IrqChannel'],
        fnv64: '0x3c118902ab457701',
      },
      {
        slot: 3,
        id: 211,
        name: 'acpi_power.adm',
        rev: '1.0',
        pci: '00:01.3',
        memKiB: 32,
        irq: 9,
        state: 'ACTIVE',
        uri: 'abanto://system/drivers/acpi_power.adm',
        capabilities: ['PowerControl', 'IrqChannel'],
        fnv64: '0x4d829011ef23008a',
      },
      {
        slot: 4,
        id: 212,
        name: 'netstack.adm',
        rev: '1.0',
        pci: '00:03.0',
        memKiB: 96,
        irq: 10,
        state: 'ACTIVE',
        uri: 'abanto://system/drivers/netstack.adm',
        capabilities: ['NetDeviceRing', 'NetSocketEndpoint', 'DmaRing', 'IrqChannel'],
        fnv64: '0x99201b7e4412cc09',
      },
      {
        slot: 5,
        id: 213,
        name: 'ps2_mouse.adm',
        rev: '1.0',
        pci: '00:01.0',
        memKiB: 32,
        irq: 12,
        state: 'ACTIVE',
        uri: 'abanto://system/drivers/ps2_mouse.adm',
        capabilities: ['InputEventRing', 'IrqChannel'],
        fnv64: '0x1a098874bc112033',
      },
      {
        slot: 6,
        id: 214,
        name: 'usb_xhci_hid.adm',
        rev: '1.0',
        pci: '00:05.0',
        memKiB: 80,
        irq: 16,
        state: 'ACTIVE',
        uri: 'abanto://system/drivers/usb_xhci_hid.adm',
        capabilities: ['PciDeviceBar', 'InputEventRing', 'DmaRing', 'IrqChannel'],
        fnv64: '0x5f339812da004190',
      },
    ],
    apps: [
      {
        slot: 1,
        id: 201,
        name: 'videoplayer',
        rev: '1.0',
        memKiB: 32,
        running: false,
        uri: 'abanto://apps/videoplayer.aep',
        appdataUri: 'abanto://users/appdata/videoplayer',
        fnv64: '0x6e00129944ab7711',
      },
      {
        slot: 2,
        id: 202,
        name: 'firefox',
        rev: '1.0',
        memKiB: 32,
        running: false,
        uri: 'abanto://apps/firefox.aep',
        appdataUri: 'abanto://users/appdata/firefox',
        fnv64: '0x7c11234455bc8822',
      },
      {
        slot: 3,
        id: 203,
        name: 'chrome',
        rev: '1.0',
        memKiB: 64,
        running: false,
        uri: 'abanto://apps/chrome.aep',
        appdataUri: 'abanto://users/appdata/chrome',
        fnv64: '0x8d22345566cd9933',
      },
      {
        slot: 4,
        id: 204,
        name: 'keyboard',
        rev: '1.0',
        memKiB: 32,
        running: false,
        uri: 'abanto://apps/keyboard.aep',
        appdataUri: 'abanto://users/appdata/keyboard',
        fnv64: '0x9e33456677deaa44',
      },
    ],
    catalog: INITIAL_CATALOG,
    vfs,
    snapshots: [initialSnapshot],
    db: {
      system: {
        kernel: 'abanto-kernel.akb (v8.0)',
        abi: 'ABANTO_ABI v8.2',
        horizon: '2426-CE',
      },
      mesh: {
        port: '0xAB80',
        protocol: 'ChaCha20-Poly1305',
      },
    },
    meshPeers: [
      { nodeId: 'abanto-node-alpha', ip: '10.80.0.1', port: 0xab80, role: 'Primary Mesh Leader', rttUs: 18, status: 'ONLINE' },
      { nodeId: 'abanto-node-beta', ip: '10.80.0.2', port: 0xab80, role: 'AFS24 Replica Node', rttUs: 42, status: 'ONLINE' },
      { nodeId: 'abanto-gpu-render', ip: '10.80.0.3', port: 0xab80, role: 'ASUTRA Spatial Worker', rttUs: 64, status: 'SYNCING' },
    ],
    scrubCount: 0,
    gcReclaimedBytes: 0,
    totalPacketsRx: 1420,
    totalPacketsTx: 980,
  };
}

export function listChildren(vfs: Record<string, VfsNode>, rawDirUri: string): VfsNode[] {
  const res = validateAbantoUri(rawDirUri);
  if (!res.ok) return [];
  const dirUri = res.uri;
  return Object.values(vfs)
    .filter((n) => n.uri !== dirUri && n.parentUri === dirUri)
    .sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === 'dir' ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
}

function ensureParents(vfs: Record<string, VfsNode>, uri: string, epoch: number): void {
  const scheme = uri.startsWith('usb0://') ? 'usb0://' : 'abanto://';
  const rest = uri.slice(scheme.length);
  const parts = rest.split('/').filter(Boolean);
  let cur = scheme;
  for (let i = 0; i < parts.length - 1; i++) {
    cur = cur.endsWith('://') ? cur + parts[i] : `${cur}/${parts[i]}`;
    if (!vfs[cur]) {
      vfs[cur] = makeNode(cur, 'dir', '', epoch, scheme === 'abanto://');
    }
  }
}

export function vfsWriteFile(
  state: OsSystemState,
  rawUri: string,
  content: string,
): { ok: true; state: OsSystemState; node: VfsNode } | { ok: false; error: string } {
  const res = validateAbantoUri(rawUri);
  if (!res.ok) return { ok: false, error: res.error };
  if (res.uri === 'abanto://' || res.uri === 'usb0://') {
    return { ok: false, error: '[VFS] write failed (InvalidPath)' };
  }
  const nextEpoch = state.epoch + 1;
  const nextVfs = { ...state.vfs };
  ensureParents(nextVfs, res.uri, nextEpoch);
  const node = makeNode(res.uri, 'file', content, nextEpoch, res.uri.startsWith('abanto://'));
  nextVfs[res.uri] = node;
  return {
    ok: true,
    node,
    state: { ...state, epoch: nextEpoch, vfs: nextVfs },
  };
}

export function vfsMkdir(
  state: OsSystemState,
  rawUri: string,
): { ok: true; state: OsSystemState } | { ok: false; error: string } {
  const res = validateAbantoUri(rawUri);
  if (!res.ok) return { ok: false, error: res.error };
  if (res.uri === 'abanto://' || res.uri === 'usb0://') {
    return { ok: false, error: '[VFS] mkdir failed (InvalidPath)' };
  }
  const nextEpoch = state.epoch + 1;
  const nextVfs = { ...state.vfs };
  ensureParents(nextVfs, res.uri, nextEpoch);
  if (!nextVfs[res.uri]) {
    nextVfs[res.uri] = makeNode(res.uri, 'dir', '', nextEpoch, res.uri.startsWith('abanto://'));
  }
  return {
    ok: true,
    state: { ...state, epoch: nextEpoch, vfs: nextVfs },
  };
}

export function vfsRemove(
  state: OsSystemState,
  rawUri: string,
): { ok: true; state: OsSystemState } | { ok: false; error: string } {
  const res = validateAbantoUri(rawUri);
  if (!res.ok) return { ok: false, error: res.error };
  if (res.uri === 'abanto://' || res.uri === 'usb0://' || !state.vfs[res.uri]) {
    return { ok: false, error: '[VFS] rm failed (NotFound)' };
  }
  const nextVfs = { ...state.vfs };
  const prefix = res.uri + '/';
  for (const key of Object.keys(nextVfs)) {
    if (key === res.uri || key.startsWith(prefix)) {
      delete nextVfs[key];
    }
  }
  return {
    ok: true,
    state: { ...state, epoch: state.epoch + 1, vfs: nextVfs },
  };
}

export function installFromUri(
  state: OsSystemState,
  rawUri: string,
): { state: OsSystemState; logs: string[] } {
  const uriCheck = validateAbantoUri(rawUri);
  if (!uriCheck.ok) {
    return { state, logs: [uriCheck.error] };
  }
  const uri = uriCheck.uri;
  const fileName = getParentAndName(uri).name;
  const stem = fileName.replace(/\.(adm|aep)$/, '').replace(/_v\d+$/, '');
  const pkg = state.catalog.find((p) => p.uri === uri || p.name === stem);

  if (fileName.endsWith('.aep') || pkg?.kind === 'AEP8') {
    const appName = stem || 'app';
    const existing = state.apps.find((a) => a.name === appName);
    const appUri = `abanto://apps/${appName}.aep`;
    const appdataUri = `abanto://users/appdata/${appName}`;
    const nextVfs = { ...state.vfs };
    ensureParents(nextVfs, appUri, state.epoch + 1);
    nextVfs[appUri] = makeNode(
      appUri,
      'file',
      `[AEP8] ${appName}.aep v${pkg?.rev ?? '1.0'} | Zero-HW Sandbox`,
      state.epoch + 1,
    );
    ensureParents(nextVfs, `${appdataUri}/.keep`, state.epoch + 1);
    if (!nextVfs[appdataUri]) {
      nextVfs[appdataUri] = makeNode(appdataUri, 'dir', '', state.epoch + 1);
    }

    if (existing) {
      return {
        state: { ...state, epoch: state.epoch + 1, vfs: nextVfs },
        logs: [
          `[APM] Magic=AEP8 -> '${appUri}' already installed in slot #${existing.slot}.`,
          `[APM] Sandbox data folder '${appdataUri}/' verified.`,
        ],
      };
    }

    const slotNum = state.apps.length + 1;
    const newApp = {
      slot: slotNum,
      id: pkg?.id ?? 205 + slotNum,
      name: appName,
      rev: pkg?.rev ?? '1.0',
      memKiB: 32,
      running: false,
      uri: appUri,
      appdataUri,
      fnv64: pkg?.fnv64 ?? `0x${pseudoHash(appName, 16)}`,
    };
    return {
      state: {
        ...state,
        epoch: state.epoch + 1,
        apps: [...state.apps, newApp],
        vfs: nextVfs,
      },
      logs: [
        `[APM] Magic=AEP8 -> Installed app '${appUri}' into slot #${slotNum}`,
        `[APM] Created sandbox data folder '${appdataUri}/'`,
      ],
    };
  }

  if (fileName.endsWith('.adm') || pkg?.kind === 'ADM8') {
    const drvName = `${stem}.adm`;
    const drvUri = `abanto://system/drivers/${drvName}`;
    const nextVfs = { ...state.vfs };
    ensureParents(nextVfs, drvUri, state.epoch + 1);
    nextVfs[drvUri] = makeNode(
      drvUri,
      'file',
      `[ADM8] ${drvName} v${pkg?.rev ?? '1.0'} | MMIO/DMA/IRQ/VFS Sandbox`,
      state.epoch + 1,
    );
    const existing = state.drivers.find((d) => d.name === drvName || d.name.startsWith(stem));
    if (existing) {
      const updatedDrivers = state.drivers.map((d) =>
        d.slot === existing.slot ? { ...d, rev: pkg?.rev ?? d.rev, state: 'ACTIVE' as const } : d,
      );
      return {
        state: { ...state, epoch: state.epoch + 1, drivers: updatedDrivers, vfs: nextVfs },
        logs: [`[APM] Magic=ADM8 -> Driver '${drvUri}' active in slot #${existing.slot}`],
      };
    }
    const slotNum = state.drivers.length + 1;
    const newDrv = {
      slot: slotNum,
      id: pkg?.id ?? 220 + slotNum,
      name: drvName,
      rev: pkg?.rev ?? '1.0',
      pci: pkg?.pci ?? '00:1b.0',
      memKiB: 48,
      irq: pkg?.irq ?? 11,
      state: 'ACTIVE' as const,
      uri: drvUri,
      capabilities: ['PciDeviceBar', 'DmaRing', 'IrqChannel'],
      fnv64: pkg?.fnv64 ?? `0x${pseudoHash(drvName, 16)}`,
    };
    return {
      state: {
        ...state,
        epoch: state.epoch + 1,
        drivers: [...state.drivers, newDrv],
        vfs: nextVfs,
      },
      logs: [`[APM] Magic=ADM8 -> Installed driver '${drvUri}' into slot #${slotNum}`],
    };
  }

  return { state, logs: [`[APM] install failed (InvalidBinary): '${uri}'`] };
}

export function updateModule(
  state: OsSystemState,
  targetName: string,
  sourceUriRaw: string,
): { state: OsSystemState; logs: string[] } {
  const uriCheck = validateAbantoUri(sourceUriRaw);
  if (!uriCheck.ok) {
    return { state, logs: [uriCheck.error] };
  }
  const sourceUri = uriCheck.uri;
  const cleanName = targetName.replace(/\.(adm|aep)$/, '');

  const appMatch = state.apps.find((a) => a.name === cleanName);
  if (appMatch) {
    const newRev = (parseFloat(appMatch.rev) + 0.1).toFixed(1);
    const nextApps = state.apps.map((a) =>
      a.name === cleanName ? { ...a, rev: newRev } : a,
    );
    return {
      state: { ...state, epoch: state.epoch + 1, apps: nextApps },
      logs: [
        `[APM] Updated 'abanto://apps/${cleanName}.aep' from '${sourceUri}' (appdata preserved, slot #${appMatch.slot})`,
      ],
    };
  }

  const drvMatch = state.drivers.find(
    (d) => d.name.replace('.adm', '') === cleanName || d.name === targetName,
  );
  if (drvMatch) {
    const isFsUpgrade = cleanName === 'abantofs' && sourceUri.includes('v25');
    const newRev = isFsUpgrade
      ? '25.0'
      : cleanName === 'audio' && sourceUri.includes('v2')
        ? '2.0'
        : (parseFloat(drvMatch.rev) + 1.0).toFixed(1);
    const nextDrivers = state.drivers.map((d) =>
      d.slot === drvMatch.slot ? { ...d, rev: newRev, state: 'ACTIVE' as const } : d,
    );
    return {
      state: {
        ...state,
        epoch: state.epoch + 1,
        fsDriverVersion: isFsUpgrade ? 'v25' : state.fsDriverVersion,
        drivers: nextDrivers,
      },
      logs: [
        `[APM] Live-updated '${drvMatch.name}' from '${sourceUri}' with zero reboot (slot #${drvMatch.slot}, active_vfs=${isFsUpgrade ? 'AFS-v25' : 'AFS-' + state.fsDriverVersion})`,
      ],
    };
  }

  return { state, logs: [`[APM] update failed (NotFound): '${targetName}'`] };
}

export function removeModule(
  state: OsSystemState,
  targetName: string,
  purge = false,
): { state: OsSystemState; logs: string[] } {
  const cleanName = targetName.replace(/\.(adm|aep)$/, '');
  const appMatch = state.apps.find((a) => a.name === cleanName);
  if (appMatch) {
    const nextApps = state.apps.filter((a) => a.name !== cleanName);
    const nextVfs = { ...state.vfs };
    delete nextVfs[appMatch.uri];
    if (purge) {
      for (const k of Object.keys(nextVfs)) {
        if (k === appMatch.appdataUri || k.startsWith(appMatch.appdataUri + '/')) {
          delete nextVfs[k];
        }
      }
      return {
        state: { ...state, epoch: state.epoch + 1, apps: nextApps, vfs: nextVfs },
        logs: [
          `[APM] Purged '${appMatch.uri}' binary and wiped '${appMatch.appdataUri}/'`,
        ],
      };
    }
    return {
      state: { ...state, epoch: state.epoch + 1, apps: nextApps, vfs: nextVfs },
      logs: [
        `[APM] Removed '${appMatch.uri}' (appdata preserved at '${appMatch.appdataUri}/')`,
      ],
    };
  }

  const drvMatch = state.drivers.find(
    (d) => d.name.replace('.adm', '') === cleanName || d.name === targetName,
  );
  if (drvMatch) {
    if (drvMatch.name === 'abantofs.adm') {
      return {
        state,
        logs: ['[APM] remove failed (DeviceBusy): cannot unload active root VFS driver abantofs.adm'],
      };
    }
    const nextDrivers = state.drivers.filter((d) => d.slot !== drvMatch.slot);
    const nextVfs = { ...state.vfs };
    delete nextVfs[drvMatch.uri];
    return {
      state: { ...state, epoch: state.epoch + 1, drivers: nextDrivers, vfs: nextVfs },
      logs: [`[APM] Unloaded & removed '${drvMatch.name}' cleanly (freed CR3 sandbox)`],
    };
  }

  return { state, logs: [`[APM] ${purge ? 'purge' : 'remove'} failed (NotFound): '${targetName}'`] };
}

export interface CliResult {
  nextState: OsSystemState;
  lines: string[];
  clear?: boolean;
  launchApp?: string;
}

export function executeCliCommand(state: OsSystemState, rawCommand: string): CliResult {
  const cmd = rawCommand.trim();
  if (!cmd) return { nextState: state, lines: [] };

  if (cmd === 'clear' || cmd === 'cls') {
    return { nextState: state, lines: [], clear: true };
  }

  if (cmd === 'help') {
    return {
      nextState: state,
      lines: [
        'Commands:',
        '  help | status | mesh | netstat | ping <host> | curl <url> | restart | off | sleep | clear',
        '  afs format <disk>              (format disk as AbantoFS v24, create abanto://)',
        '  afs verify <disk> | afs status (strict 0xAF240001 3x SB & 2426 CE check)',
        '  install <disk>                 (strict AFS-only OS installer gate)',
        '  ls [abanto:// | usb0://] | mkdir <uri> | cat <uri> | rm <uri>',
        '  write <abanto://path> <text>   (AEAD ChaCha20-Poly1305 CoW write via abantofs.adm)',
        '  snapshot [name] | snap | history | rollback <epoch|name> | scrub | gc',
        '  db put <table> <key> <val> | db query [table]',
        '  apm install abanto://samples/audio.adm | abanto://samples/chrome.aep',
        '  apm update abantofs usb0://abantofs_v25.adm',
        '  apm run abanto://apps/chrome.aep | apm remove <name> | apm purge <name> | apm list | apm catalog',
        '  (aliases: adm / modctl; power: reboot / shutdown)',
      ],
    };
  }

  if (cmd === 'status') {
    const upSec = Math.floor((Date.now() - state.bootTimeMs) / 1000);
    return {
      nextState: state,
      lines: [
        'ABANTO-KERNEL v8.0 (AKB8 Ring-0) + ABANTO-OS (AOS8 Ring-3) + ASUTRA-GUI (AUI8)',
        `  Uptime: ${upSec}s | Epoch: #${state.epoch} | FS Driver: abantofs.adm (${state.fsDriverVersion})`,
        `  Hardware: x86_64 SMP 4 CPUs | 256 MiB RAM | NVMe 4Kn | xHCI USB 3.0 | 0xAB80 Mesh`,
        `  Active Drivers (.adm): ${state.drivers.length} | Installed Apps (.aep): ${state.apps.length} | Snapshots: ${state.snapshots.length}`,
      ],
    };
  }

  if (cmd === 'afs' || cmd === 'afs status') {
    const diskLines = Object.values(state.disks).map(
      (d) =>
        `  ${d.id}: ${d.afsFormatted ? 'FORMATTED' : 'RAW'} | magic=${d.magic} | SB=${d.superblockCopies}/3 | CE=${d.ceDescriptorCopies}/3 | os=${d.osInstalled}`,
    );
    return {
      nextState: state,
      lines: [
        `[AFS] Active Driver: abantofs.adm ${state.fsDriverVersion} (AFS-ULTIMA 0xAF240001, horizon 2426 CE)`,
        `[AFS] VFS Objects: ${Object.keys(state.vfs).length} | Epoch: #${state.epoch} | Scrubs: ${state.scrubCount}`,
        ...diskLines,
      ],
    };
  }

  if (cmd === 'afs format' || cmd.startsWith('afs format ')) {
    const diskName = cmd === 'afs format' ? 'nvme0' : cmd.slice('afs format '.length).trim();
    const disk = state.disks[diskName];
    if (!disk) {
      return { nextState: state, lines: [`[AFS] Unknown block device '${diskName}'. Available: nvme0, nvme1`] };
    }
    const nextDisk = {
      ...disk,
      afsFormatted: true,
      superblockCopies: 3,
      ceDescriptorCopies: 3,
      magic: '0xAF240001',
      horizonYear: 2426,
    };
    return {
      nextState: {
        ...state,
        epoch: state.epoch + 1,
        disks: { ...state.disks, [diskName]: nextDisk },
      },
      lines: [
        `[AFS] Formatting '${diskName}' as ABANTO-AFS24 (4Kn LBA alignment)...`,
        `[AFS] Wrote 3x Superblock (0xAF240001) + 3x 2426 CE Descriptors + ChaCha20-Poly1305 root key.`,
        `[AFS] '${diskName}' verified and mounted on abanto://.`,
      ],
    };
  }

  if (cmd.startsWith('afs verify ')) {
    const diskName = cmd.slice('afs verify '.length).trim();
    const disk = state.disks[diskName];
    if (!disk) {
      return { nextState: state, lines: [`[AFS] Unknown block device '${diskName}'.`] };
    }
    if (!disk.afsFormatted) {
      return { nextState: state, lines: [AFS_ONLY_REQUIRED_ERR_MSG] };
    }
    return {
      nextState: state,
      lines: [
        `[AFS] Verified '${diskName}': magic=0xAF240001 SB ${disk.superblockCopies}/3, 2426 CE Desc ${disk.ceDescriptorCopies}/3 [PASS]`,
      ],
    };
  }

  if (cmd === 'install' || cmd.startsWith('install ') || cmd.startsWith('os install ')) {
    const diskName = cmd.startsWith('os install ')
      ? cmd.slice('os install '.length).trim()
      : cmd.startsWith('install ')
        ? cmd.slice('install '.length).trim()
        : 'nvme0';
    const disk = state.disks[diskName];
    if (!disk) {
      return { nextState: state, lines: [`[INSTALL] Unknown disk '${diskName}'.`] };
    }
    if (!disk.afsFormatted) {
      return { nextState: state, lines: [AFS_ONLY_REQUIRED_ERR_MSG] };
    }
    return {
      nextState: {
        ...state,
        disks: { ...state.disks, [diskName]: { ...disk, osInstalled: true } },
      },
      lines: [
        `[INSTALL] Strict AFS-only gate passed on '${diskName}' (0xAF240001).`,
        `[INSTALL] Installed AKB8 (abanto-kernel.akb), AOS8 (abanto-os.aos), AUI8 (asutra-gui.aui) onto '${diskName}'.`,
      ],
    };
  }

  if (cmd === 'ls' || cmd.startsWith('ls ')) {
    const target = cmd === 'ls' ? 'abanto://' : cmd.slice(3).trim();
    const uriCheck = validateAbantoUri(target);
    if (!uriCheck.ok) return { nextState: state, lines: [uriCheck.error] };
    const node = state.vfs[uriCheck.uri];
    if (!node) return { nextState: state, lines: [`[VFS] ls failed (NotFound): '${uriCheck.uri}'`] };
    if (node.kind === 'file') {
      return {
        nextState: state,
        lines: [`FILE  ${node.sizeBytes.toString().padStart(6)} B  epoch=${node.epoch}  ${node.uri}`],
      };
    }
    const items = listChildren(state.vfs, uriCheck.uri);
    if (items.length === 0) return { nextState: state, lines: [`(empty directory: ${uriCheck.uri})`] };
    return {
      nextState: state,
      lines: items.map((item) =>
        item.kind === 'dir'
          ? `DIR   ${'<DIR>'.padStart(8)}  ${item.name}/`
          : `FILE  ${(item.sizeBytes + ' B').padStart(8)}  ${item.name}`,
      ),
    };
  }

  if (cmd.startsWith('mkdir ')) {
    const target = cmd.slice(6).trim();
    const res = vfsMkdir(state, target);
    if (!res.ok) return { nextState: state, lines: [res.error] };
    return { nextState: res.state, lines: [`[VFS] Created directory '${normalizeUri(target)}'`] };
  }

  if (cmd.startsWith('write ')) {
    const rest = cmd.slice(6).trim();
    const sp = rest.indexOf(' ');
    if (sp === -1) {
      return { nextState: state, lines: ['Usage: write <abanto://path> <text>'] };
    }
    const uri = rest.slice(0, sp).trim();
    const text = rest.slice(sp + 1);
    const res = vfsWriteFile(state, uri, text);
    if (!res.ok) return { nextState: state, lines: [res.error] };
    return {
      nextState: res.state,
      lines: [
        `[VFS] AEAD ChaCha20-Poly1305 CoW write '${res.node.uri}' (${res.node.sizeBytes} B, sha3=${res.node.merkleSha3.slice(0, 12)}, epoch=#${res.state.epoch})`,
      ],
    };
  }

  if (cmd.startsWith('cat ')) {
    const target = cmd.slice(4).trim();
    const uriCheck = validateAbantoUri(target);
    if (!uriCheck.ok) return { nextState: state, lines: [uriCheck.error] };
    const node = state.vfs[uriCheck.uri];
    if (!node || node.kind !== 'file') {
      return { nextState: state, lines: [`[VFS] cat failed (NotFound): '${uriCheck.uri}'`] };
    }
    return { nextState: state, lines: node.content.split('\n') };
  }

  if (cmd.startsWith('rm ')) {
    const target = cmd.slice(3).trim();
    const res = vfsRemove(state, target);
    if (!res.ok) return { nextState: state, lines: [res.error] };
    return { nextState: res.state, lines: [`[VFS] Removed '${normalizeUri(target)}'`] };
  }

  if (cmd === 'snap' || cmd === 'snapshot' || cmd.startsWith('snapshot ')) {
    const name = cmd.startsWith('snapshot ')
      ? cmd.slice('snapshot '.length).trim() || `snap-${state.epoch}`
      : `snap-${state.epoch}`;
    const snap: AfsSnapshot = {
      epoch: state.epoch,
      name,
      createdAt: new Date().toISOString(),
      nodeCount: Object.keys(state.vfs).length,
      merkleRoot: pseudoHash(`${name}:${state.epoch}:${Object.keys(state.vfs).length}`, 32),
      vfsCopy: structuredClone(state.vfs),
    };
    return {
      nextState: {
        ...state,
        epoch: state.epoch + 1,
        snapshots: [...state.snapshots, snap],
      },
      lines: [
        `[AFS-TIMETRAVEL] Captured CoW snapshot '${name}' at epoch=#${snap.epoch} (${snap.nodeCount} objects, merkle=${snap.merkleRoot.slice(0, 12)})`,
      ],
    };
  }

  if (cmd === 'history') {
    return {
      nextState: state,
      lines: [
        'EPOCH | NAME              | OBJECTS | MERKLE ROOT',
        ...state.snapshots.map(
          (s) =>
            `#${s.epoch.toString().padEnd(4)} | ${s.name.padEnd(17)} | ${s.nodeCount.toString().padEnd(7)} | ${s.merkleRoot.slice(0, 16)}`,
        ),
      ],
    };
  }

  if (cmd.startsWith('rollback ')) {
    const key = cmd.slice('rollback '.length).trim();
    const ep = Number(key.replace(/^#/, ''));
    const snap = state.snapshots.find((s) => s.name === key || (!Number.isNaN(ep) && s.epoch === ep));
    if (!snap) {
      return { nextState: state, lines: [`[AFS-TIMETRAVEL] Snapshot '${key}' not found.`] };
    }
    return {
      nextState: {
        ...state,
        epoch: state.epoch + 1,
        vfs: structuredClone(snap.vfsCopy),
      },
      lines: [
        `[AFS-TIMETRAVEL] Rolled back VFS atomically to '${snap.name}' (epoch=#${snap.epoch}, ${snap.nodeCount} objects restored)`,
      ],
    };
  }

  if (cmd === 'scrub') {
    const count = Object.keys(state.vfs).length;
    return {
      nextState: { ...state, scrubCount: state.scrubCount + 1 },
      lines: [
        `[AFS-SCRUB] Verified SHA3-256 Merkle proofs & RS(512,480) parity across ${count} objects: 0 errors.`,
      ],
    };
  }

  if (cmd === 'gc') {
    return {
      nextState: { ...state, gcReclaimedBytes: state.gcReclaimedBytes + 4096 },
      lines: ['[AFS-GC] Reclaimed 4096 B of unreferenced CoW dead extents.'],
    };
  }

  if (cmd.startsWith('db ')) {
    const parts = cmd.slice(3).trim().split(/\s+/);
    if (parts[0] === 'put' && parts.length >= 4) {
      const [_, table, key, ...valParts] = parts;
      const val = valParts.join(' ');
      const nextTable = { ...(state.db[table] ?? {}), [key]: val };
      return {
        nextState: { ...state, db: { ...state.db, [table]: nextTable } },
        lines: [`[DME2] PUT ${table}.${key} = "${val}"`],
      };
    }
    if (parts[0] === 'query') {
      const table = parts[1];
      if (!table) {
        return {
          nextState: state,
          lines: [`[DME2] Tables: ${Object.keys(state.db).join(', ')}`],
        };
      }
      const rows = state.db[table];
      if (!rows) return { nextState: state, lines: [`[DME2] Table '${table}' is empty.`] };
      return {
        nextState: state,
        lines: Object.entries(rows).map(([k, v]) => `  ${table}.${k} = ${v}`),
      };
    }
    return { nextState: state, lines: ['Usage: db put <table> <key> <val> | db query [table]'] };
  }

  if (cmd === 'mesh') {
    return {
      nextState: state,
      lines: [
        '[0xAB80 MESH] Active Kernel Mesh Peers:',
        ...state.meshPeers.map(
          (p) => `  ${p.nodeId.padEnd(20)} ${p.ip}:0xAB80  rtt=${p.rttUs}us  [${p.status}]  ${p.role}`,
        ),
      ],
    };
  }

  if (cmd === 'netstat') {
    const netActive = state.drivers.some((d) => d.name === 'netstack.adm');
    if (!netActive) {
      return { nextState: state, lines: ['[NET] netstack.adm unavailable (apm install abanto://samples/netstack.adm)'] };
    }
    return {
      nextState: state,
      lines: [
        `[NET] netstack.adm ACTIVE | rx_packets=${state.totalPacketsRx} tx_packets=${state.totalPacketsTx} | BBR=ProbeBW | TLS=1.3-ChaCha20`,
        '  tcp  10.80.0.10:43904 -> 10.80.0.1:43904  ESTABLISHED (0xAB80 Mesh)',
        '  tcp  10.80.0.10:443   -> 10.80.0.2:443    LISTEN      (ASUTRA-Portal)',
      ],
    };
  }

  if (cmd === 'ping' || cmd.startsWith('ping ')) {
    const host = cmd === 'ping' ? '10.80.0.1' : cmd.slice(5).trim();
    return {
      nextState: { ...state, totalPacketsTx: state.totalPacketsTx + 3, totalPacketsRx: state.totalPacketsRx + 3 },
      lines: [
        `[NET] PING ${host} via netstack.adm (BBR):`,
        `  64 bytes from ${host}: seq=1 ttl=64 rtt=18us`,
        `  64 bytes from ${host}: seq=2 ttl=64 rtt=17us`,
        `  64 bytes from ${host}: seq=3 ttl=64 rtt=19us`,
      ],
    };
  }

  if (cmd === 'curl' || cmd.startsWith('curl ')) {
    const url = cmd === 'curl' ? 'abanto://mesh.local/v8' : cmd.slice(5).trim();
    return {
      nextState: { ...state, totalPacketsTx: state.totalPacketsTx + 1, totalPacketsRx: state.totalPacketsRx + 1 },
      lines: [
        `[NET] GET ${url} -> HTTP/2 200 OK tls=1.3-ChaCha20 alpn=h2 bytes=418 rtt=21us`,
        `  {"kernel":"ABANTO-KERNEL v8.0","abi":8,"fs":"${state.fsDriverVersion}","mesh":"0xAB80"}`,
      ],
    };
  }

  if (cmd === 'restart' || cmd === 'reboot') {
    return {
      nextState: { ...state, powerState: 'restarting' },
      lines: ['[POWER] Dispatching Restart to acpi_power.adm...'],
    };
  }

  if (cmd === 'off' || cmd === 'shutdown') {
    return {
      nextState: { ...state, powerState: 'off' },
      lines: ['[POWER] Dispatching Power Off to acpi_power.adm...'],
    };
  }

  if (cmd === 'sleep') {
    return {
      nextState: { ...state, powerState: 'sleeping' },
      lines: ['[POWER] Entering ACPI S3 Sleep via acpi_power.adm...'],
    };
  }

  // APM / ADM / MODCTL
  if (cmd === 'apm' || cmd === 'adm' || cmd === 'modctl') {
    return {
      nextState: state,
      lines: ['Usage: apm list | catalog | install <uri> | update <name> <uri> | remove <name> | purge <name> | run <uri>'],
    };
  }

  if (cmd.startsWith('apm ') || cmd.startsWith('adm ') || cmd.startsWith('modctl ')) {
    const sub = cmd.replace(/^(apm|adm|modctl)\s+/, '').trim();
    if (sub === 'list') {
      return {
        nextState: state,
        lines: [
          `[APM] === KERNEL DRIVERS (.adm / ADM8 — MMIO/DMA/IRQ/VFS Sandbox) === (${state.drivers.length})`,
          '  ID   | NAME              | REV   | PCI     | MEM_KiB | IRQ | STATE',
          ...state.drivers.map(
            (d) =>
              `  #${d.id.toString().padEnd(3)} | ${d.name.padEnd(17)} | v${d.rev.padEnd(4)} | ${d.pci.padEnd(7)} | ${d.memKiB.toString().padEnd(7)} | ${d.irq.toString().padEnd(3)} | ${d.state}`,
          ),
          `[APM] === USER APPLICATIONS (.aep / AEP8 — Zero-HW Sandbox) === (${state.apps.length})`,
          '  ID   | APP               | REV   | CAPS                         | MEM_KiB | STATE',
          ...state.apps.map(
            (a) =>
              `  #${a.id.toString().padEnd(3)} | ${a.name.padEnd(17)} | v${a.rev.padEnd(4)} | Heap+AFS+AsutraRing (No-HW)  | ${a.memKiB.toString().padEnd(7)} | ${a.running ? 'RUNNING' : 'INSTALLED'}`,
          ),
        ],
      };
    }

    if (sub === 'catalog') {
      return {
        nextState: state,
        lines: [
          `[APM] Discoverable Packages (${state.catalog.length}):`,
          ...state.catalog.map(
            (p) =>
              `  [${p.kind}] ${p.uri} (${p.sizeBytes} B, id=${p.id}, rev=v${p.rev})`,
          ),
        ],
      };
    }

    if (sub.startsWith('install ')) {
      const uri = sub.slice('install '.length).trim();
      const { state: next, logs } = installFromUri(state, uri);
      return { nextState: next, lines: logs };
    }

    if (sub.startsWith('update ')) {
      const parts = sub.slice('update '.length).trim().split(/\s+/);
      if (parts.length < 2) {
        return { nextState: state, lines: ['Usage: apm update <name> <abanto://... | usb0://...>'] };
      }
      const { state: next, logs } = updateModule(state, parts[0], parts[1]);
      return { nextState: next, lines: logs };
    }

    if (sub.startsWith('remove ')) {
      const name = sub.slice('remove '.length).trim();
      const { state: next, logs } = removeModule(state, name, false);
      return { nextState: next, lines: logs };
    }

    if (sub.startsWith('purge ')) {
      const name = sub.slice('purge '.length).trim();
      const { state: next, logs } = removeModule(state, name, true);
      return { nextState: next, lines: logs };
    }

    if (sub.startsWith('run ')) {
      const uri = sub.slice('run '.length).trim();
      const check = validateAbantoUri(uri);
      if (!check.ok) return { nextState: state, lines: [check.error] };
      const stem = getParentAndName(check.uri).name.replace(/\.aep$/, '');
      const app = state.apps.find((a) => a.name === stem);
      if (!app) {
        return {
          nextState: state,
          lines: [
            `[APM] run failed (NotFound): '${check.uri}'. Install via 'apm install abanto://samples/${stem}.aep' first.`,
          ],
        };
      }
      const nextApps = state.apps.map((a) => (a.name === stem ? { ...a, running: true } : a));
      return {
        nextState: { ...state, apps: nextApps },
        launchApp: stem,
        lines: [
          `[APM] Launched '${check.uri}' in ASUTRA GUI window (slot #${app.slot}, Zero-HW Sandbox)`,
          `[APM] Sandbox Cap -> RW ONLY '${app.appdataUri}/' (other folders BLOCKED)`,
        ],
      };
    }

    return { nextState: state, lines: [`Unknown apm subcommand '${sub}'. Try 'apm list' or 'apm catalog'.`] };
  }

  return { nextState: state, lines: ["Unknown command. Type 'help'."] };
}
