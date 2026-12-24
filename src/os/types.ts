export type BinaryMagic = 'AKB8' | 'AOS8' | 'AUI8' | 'ADM8' | 'AEP8';

export type PowerState = 'running' | 'sleeping' | 'restarting' | 'off';

export interface AdmDriverSlot {
  slot: number;
  id: number;
  name: string;
  rev: string;
  pci: string;
  memKiB: number;
  irq: number | string;
  state: 'ACTIVE' | 'STANDBY' | 'UPDATING';
  uri: string;
  capabilities: string[];
  fnv64: string;
}

export interface AepAppSlot {
  slot: number;
  id: number;
  name: string;
  rev: string;
  memKiB: number;
  running: boolean;
  uri: string;
  appdataUri: string;
  fnv64: string;
}

export interface CatalogPackage {
  name: string;
  kind: 'ADM8' | 'AEP8';
  id: number;
  rev: string;
  sizeBytes: number;
  uri: string;
  category: 'samples' | 'system/drivers' | 'apps' | 'usb0';
  pci?: string;
  irq?: number | string;
  description: string;
  fnv64: string;
}

export interface VfsNode {
  uri: string;
  name: string;
  parentUri: string;
  kind: 'dir' | 'file';
  content: string;
  sizeBytes: number;
  merkleSha3: string;
  aeadEncrypted: boolean;
  epoch: number;
  modifiedAt: string;
}

export interface AfsSnapshot {
  epoch: number;
  name: string;
  createdAt: string;
  nodeCount: number;
  merkleRoot: string;
  vfsCopy: Record<string, VfsNode>;
}

export interface DiskState {
  id: string;
  label: string;
  sizeGiB: number;
  afsFormatted: boolean;
  superblockCopies: number;
  ceDescriptorCopies: number;
  magic: string;
  horizonYear: number;
  osInstalled: boolean;
}

export interface MeshPeer {
  nodeId: string;
  ip: string;
  port: number;
  role: string;
  rttUs: number;
  status: 'ONLINE' | 'SYNCING';
}

export interface OsSystemState {
  bootTimeMs: number;
  powerState: PowerState;
  fsDriverVersion: 'v24' | 'v25';
  epoch: number;
  disks: Record<string, DiskState>;
  drivers: AdmDriverSlot[];
  apps: AepAppSlot[];
  catalog: CatalogPackage[];
  vfs: Record<string, VfsNode>;
  snapshots: AfsSnapshot[];
  db: Record<string, Record<string, string>>;
  meshPeers: MeshPeer[];
  scrubCount: number;
  gcReclaimedBytes: number;
  totalPacketsRx: number;
  totalPacketsTx: number;
}
