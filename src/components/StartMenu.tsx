import React from 'react';
import {
  Cpu,
  FolderOpen,
  Globe,
  Keyboard,
  Layers,
  Package,
  PlaySquare,
  Power,
  RotateCcw,
  Moon,
  Terminal,
} from 'lucide-react';
import { OsSystemState } from '../os/types';
import { WindowKind } from '../os/wmTypes';

interface StartMenuProps {
  open: boolean;
  osState: OsSystemState;
  onLaunch: (kind: WindowKind, opts?: { apmTab?: 'ALL' | 'samples' | 'system/drivers' | 'apps' | 'DeviceMgr'; initialPath?: string }) => void;
  onPowerAction: (action: 'sleep' | 'restart' | 'off') => void;
  onClose: () => void;
}

export const StartMenu: React.FC<StartMenuProps> = ({
  open,
  osState,
  onLaunch,
  onPowerAction,
  onClose,
}) => {
  if (!open) return null;

  const items: Array<{
    kind: WindowKind;
    label: string;
    desc: string;
    icon: React.ReactNode;
    apmTab?: 'ALL' | 'samples' | 'system/drivers' | 'apps' | 'DeviceMgr';
  }> = [
    {
      kind: 'terminal',
      label: 'Asutra Terminal',
      desc: 'Tier 5 CLI (abanto://, afs, apm, mesh)',
      icon: <Terminal className="h-4 w-4 text-emerald-400" />,
    },
    {
      kind: 'explorer',
      label: 'Abanto Explorer',
      desc: 'abanto:// & usb0:// AFS Browser',
      icon: <FolderOpen className="h-4 w-4 text-amber-300" />,
    },
    {
      kind: 'apm',
      label: 'APM Package Center',
      desc: 'Hot-swap .adm drivers & .aep apps',
      icon: <Package className="h-4 w-4 text-sky-300" />,
      apmTab: 'ALL',
    },
    {
      kind: 'apm',
      label: 'Device Manager',
      desc: 'PCIe, IRQ, DMA & CR3 Isolation',
      icon: <Cpu className="h-4 w-4 text-cyan-300" />,
      apmTab: 'DeviceMgr',
    },
    {
      kind: 'chrome',
      label: 'Abanto Chrome',
      desc: 'chrome.aep (Zero-HW Sandbox)',
      icon: <Globe className="h-4 w-4 text-blue-400" />,
    },
    {
      kind: 'firefox',
      label: 'Abanto Firefox',
      desc: 'firefox.aep (Zero-HW Sandbox)',
      icon: <Globe className="h-4 w-4 text-orange-400" />,
    },
    {
      kind: 'videoplayer',
      label: 'ASUTRA VideoPlayer',
      desc: 'videoplayer.aep (AsutraCommandRing)',
      icon: <PlaySquare className="h-4 w-4 text-purple-400" />,
    },
    {
      kind: 'keyboard',
      label: 'On-Screen Keyboard',
      desc: 'keyboard.aep (AsutraInputRing)',
      icon: <Keyboard className="h-4 w-4 text-slate-200" />,
    },
    {
      kind: 'architecture',
      label: 'Tier 0-6 Architecture',
      desc: 'AKB8 / AOS8 / AUI8 & Kani Proofs',
      icon: <Layers className="h-4 w-4 text-indigo-300" />,
    },
  ];

  return (
    <div className="fixed bottom-12 left-2 z-[9998] w-[360px] overflow-hidden rounded-xl border border-sky-300/60 bg-[#0b2144]/92 shadow-[0_20px_60px_rgba(0,0,0,0.8)] backdrop-blur-2xl">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-sky-300/25 bg-gradient-to-r from-sky-500/30 to-blue-900/40 px-4 py-3">
        <div>
          <div className="text-sm font-bold text-white">ABANTO-KERNEL v8.0</div>
          <div className="text-[11px] text-sky-200/80">
            ASUTRA-GUI (AUI8) · AFS-{osState.fsDriverVersion} · Epoch #{osState.epoch}
          </div>
        </div>
        <span className="rounded border border-emerald-400/40 bg-emerald-500/20 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
          RING-3
        </span>
      </div>

      {/* App List */}
      <div className="max-h-[380px] overflow-y-auto p-2 space-y-1">
        {items.map((item) => (
          <button
            key={`${item.kind}-${item.label}`}
            type="button"
            onClick={() => {
              onLaunch(item.kind, { apmTab: item.apmTab });
              onClose();
            }}
            className="flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-sky-400/20"
          >
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/15 bg-slate-900/60">
              {item.icon}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-100">{item.label}</div>
              <div className="truncate text-[11px] text-slate-400">{item.desc}</div>
            </div>
          </button>
        ))}
      </div>

      {/* Power Controls */}
      <div className="flex items-center justify-between border-t border-white/15 bg-[#07152b]/90 px-3 py-2.5">
        <span className="text-[11px] text-slate-400 font-mono">acpi_power.adm</span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              onPowerAction('sleep');
              onClose();
            }}
            className="flex items-center gap-1 rounded border border-white/15 bg-white/10 px-2 py-1 text-[11px] text-slate-200 hover:bg-sky-500/30"
          >
            <Moon className="h-3 w-3" /> Sleep
          </button>
          <button
            type="button"
            onClick={() => {
              onPowerAction('restart');
              onClose();
            }}
            className="flex items-center gap-1 rounded border border-white/15 bg-white/10 px-2 py-1 text-[11px] text-slate-200 hover:bg-amber-500/30"
          >
            <RotateCcw className="h-3 w-3" /> Restart
          </button>
          <button
            type="button"
            onClick={() => {
              onPowerAction('off');
              onClose();
            }}
            className="flex items-center gap-1 rounded border border-red-400/30 bg-red-600/40 px-2 py-1 text-[11px] text-red-100 hover:bg-red-500/60"
          >
            <Power className="h-3 w-3" /> Off
          </button>
        </div>
      </div>
    </div>
  );
};
