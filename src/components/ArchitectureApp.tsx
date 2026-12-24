import React, { useState } from 'react';
import { CheckCircle2, Image as ImageIcon, Layers, Shield } from 'lucide-react';

const TIERS = [
  {
    tier: 'Tier 6',
    name: 'ASUTRA-GUI (asutra-gui.aui)',
    magic: 'AUI8',
    ring: 'Ring-3',
    desc: 'Lock-free ASBC spatial glass UI, Windows 7 Aero Glass WM, APM Center & live .aep compositor.',
  },
  {
    tier: 'Tier 5',
    name: 'ABANTO-OS CLI & Time-Travel (abanto-os.aos)',
    magic: 'AOS8',
    ring: 'Ring-3',
    desc: 'Thin FsClient VFS proxy (abanto://, usb0://), 0xAB80 Mesh, apm hot-swap, and atomic CoW snapshot rollback.',
  },
  {
    tier: 'Tier 4',
    name: 'Zero-Bypass Data Plane & Sandboxes',
    magic: 'ADM8 / AEP8',
    ring: 'Ring-3 CR3',
    desc: 'Separate CR3 address spaces: .adm hardware drivers vs zero-HW .aep user apps (Heap + AFS + AsutraCommandRing only).',
  },
  {
    tier: 'Tier 3',
    name: 'Autonomous AMIS & 0xAB80 Kernel Mesh',
    magic: 'AOS8',
    ring: 'Ring-3',
    desc: 'Multi-node discovery over UDP 0xAB80, live hot-reload of abantofs.adm -> abantofs_v25.adm with zero reboot.',
  },
  {
    tier: 'Tier 2',
    name: 'AFS-ULTIMA & Memory Fabric (abantofs.adm)',
    magic: '0xAF240001',
    ring: 'Ring-3 / Ring-0',
    desc: 'ChaCha20-Poly1305 AEAD, SHA3-256 Merkle tree, DME2 embedded DB, RS(512,480) FEC, 2426 CE descriptor.',
  },
  {
    tier: 'Tier 1',
    name: 'Formally Verified Nano-Nucleus (abanto-kernel.akb)',
    magic: 'AKB8',
    ring: 'Ring-0',
    desc: 'Kani formal proofs (ring index bounds, capability attenuation non-escalation), syscalls 1..=16 & 60, TSS/IDT.',
  },
  {
    tier: 'Tier 0',
    name: 'Bare-Metal Hardware & Bootloaders',
    magic: 'BIOS / PE32+',
    ring: 'Ring-0',
    desc: 'abanto-bios-boot & BOOTX64.EFI UEFI loader, SMP 4-CPU wakeup, PCIe, NVMe 4Kn, xHCI USB 3.0, ACPI.',
  },
];

const HEADERS = [
  { magic: 'AKB8', file: 'abanto-kernel.akb', type: '1 (Kernel)', va: '0xFFFF_FFFF_8000_0000' },
  { magic: 'AOS8', file: 'abanto-os.aos', type: '2 (OS)', va: '0x0000_0000_0040_0000' },
  { magic: 'AUI8', file: 'asutra-gui.aui', type: '3 (GUI)', va: '0x0000_0000_0080_0000' },
  { magic: 'ADM8', file: '*.adm Drivers', type: '4 (Driver)', va: 'Isolated CR3 Sandbox' },
  { magic: 'AEP8', file: '*.aep Apps', type: '5 (App)', va: 'Zero-HW CR3 Sandbox' },
];

export const ArchitectureApp: React.FC = () => {
  const [view, setView] = useState<'stack' | 'diagram'>('stack');

  return (
    <div className="flex h-full flex-col text-xs text-slate-200">
      <div className="flex items-center justify-between border-b border-sky-300/20 bg-[#0b2040] px-3 py-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setView('stack')}
            className={`flex items-center gap-1.5 rounded px-2.5 py-1 font-medium ${
              view === 'stack' ? 'bg-sky-500/30 text-white border border-sky-300/40' : 'text-slate-300 hover:bg-white/10'
            }`}
          >
            <Layers className="h-3.5 w-3.5" /> Tier 0-6 Stack & ABI
          </button>
          <button
            type="button"
            onClick={() => setView('diagram')}
            className={`flex items-center gap-1.5 rounded px-2.5 py-1 font-medium ${
              view === 'diagram' ? 'bg-sky-500/30 text-white border border-sky-300/40' : 'text-slate-300 hover:bg-white/10'
            }`}
          >
            <ImageIcon className="h-3.5 w-3.5" /> Architecture Blueprint
          </button>
        </div>
        <span className="font-mono text-[10px] text-emerald-300">ABANTO_ABI v8.2</span>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {view === 'diagram' ? (
          <div className="flex flex-col items-center gap-3">
            <img
              src="/abanto-kernel-v8.png"
              alt="ABANTO-KERNEL v8.0 Architecture Diagram"
              className="w-full rounded-lg border border-sky-300/30 shadow-lg"
            />
          </div>
        ) : (
          <>
            <div className="space-y-2">
              {TIERS.map((t) => (
                <div
                  key={t.tier}
                  className="rounded-lg border border-sky-300/20 bg-[#081934] p-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-sky-500/25 px-1.5 py-0.5 font-mono text-[10px] font-bold text-sky-200">
                        {t.tier}
                      </span>
                      <span className="font-semibold text-white">{t.name}</span>
                    </div>
                    <span className="font-mono text-[10px] text-cyan-300">
                      {t.magic} · {t.ring}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-300">{t.desc}</p>
                </div>
              ))}
            </div>

            <div className="rounded-lg border border-white/10 bg-[#07152a] p-3">
              <div className="mb-2 flex items-center gap-1.5 font-semibold text-sky-200">
                <Shield className="h-4 w-4 text-emerald-300" /> 32-Byte Custom Binary Headers & Kani Formal Proofs
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="border-b border-white/10 text-sky-300">
                    <tr>
                      <th className="py-1 pr-3">Magic</th>
                      <th className="py-1 pr-3">Artifact</th>
                      <th className="py-1 pr-3">Type</th>
                      <th className="py-1">Load Base VA</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5">
                    {HEADERS.map((h) => (
                      <tr key={h.magic}>
                        <td className="py-1 pr-3 font-bold text-emerald-300">{h.magic}</td>
                        <td className="py-1 pr-3 text-white">{h.file}</td>
                        <td className="py-1 pr-3 text-slate-300">{h.type}</td>
                        <td className="py-1 text-cyan-200">{h.va}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-2.5 flex flex-wrap gap-2 text-[10px] font-mono text-emerald-300">
                <span className="flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5">
                  <CheckCircle2 className="h-3 w-3" /> proof_ring_index_always_in_bounds
                </span>
                <span className="flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5">
                  <CheckCircle2 className="h-3 w-3" /> proof_capability_attenuation_never_escalates
                </span>
                <span className="flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5">
                  <CheckCircle2 className="h-3 w-3" /> proof_input_ring_index_in_bounds
                </span>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
