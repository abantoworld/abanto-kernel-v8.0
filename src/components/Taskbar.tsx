import React, { useEffect, useState } from 'react';
import { HardDrive, Network, ShieldCheck } from 'lucide-react';
import { OsSystemState } from '../os/types';
import { OsWindow } from '../os/wmTypes';

interface TaskbarProps {
  windows: OsWindow[];
  focusedId: string | null;
  startMenuOpen: boolean;
  osState: OsSystemState;
  onToggleStartMenu: () => void;
  onWindowClick: (id: string) => void;
  getWindowIcon: (kind: OsWindow['kind']) => React.ReactNode;
}

export const Taskbar: React.FC<TaskbarProps> = ({
  windows,
  focusedId,
  startMenuOpen,
  osState,
  onToggleStartMenu,
  onWindowClick,
  getWindowIcon,
}) => {
  const [clock, setClock] = useState(() => new Date());

  useEffect(() => {
    const id = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  const netOnline = osState.drivers.some((d) => d.name === 'netstack.adm');

  return (
    <div className="fixed inset-x-0 bottom-0 z-[9999] flex h-11 items-center justify-between border-t border-sky-300/40 bg-gradient-to-b from-[#13386b]/85 via-[#0a2142]/92 to-[#06152c]/96 px-2 backdrop-blur-xl shadow-[0_-4px_24px_rgba(0,0,0,0.5)]">
      {/* Top specular glass line */}
      <div className="pointer-events-none absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-sky-200/20 via-sky-200/70 to-sky-200/20" />

      <div className="flex items-center gap-2 min-w-0 flex-1">
        {/* Abanto Aero Orb Start Button */}
        <button
          type="button"
          onClick={onToggleStartMenu}
          title="Abanto Start Menu"
          className={`group relative flex h-9 items-center gap-2 rounded-full border px-3 transition-all ${
            startMenuOpen
              ? 'border-sky-200/80 bg-gradient-to-b from-sky-400/70 to-blue-700/90 shadow-[0_0_16px_rgba(56,189,248,0.65)]'
              : 'border-sky-300/45 bg-gradient-to-b from-sky-500/45 via-blue-700/70 to-slate-900/90 hover:border-sky-200/75 hover:shadow-[0_0_14px_rgba(56,189,248,0.5)]'
          }`}
        >
          <span className="flex h-5 w-5 items-center justify-center rounded-full bg-gradient-to-br from-cyan-300 via-sky-500 to-blue-800 text-[11px] font-black text-white shadow-inner">
            A8
          </span>
          <span className="text-xs font-semibold tracking-wide text-white hidden sm:inline">
            Abanto
          </span>
        </button>

        {/* Running Taskbar Window Pills */}
        <div className="flex items-center gap-1.5 overflow-x-auto py-1">
          {windows.map((win) => {
            const active = win.id === focusedId && !win.minimized;
            return (
              <button
                key={win.id}
                type="button"
                onClick={() => onWindowClick(win.id)}
                className={`flex h-8 max-w-[175px] shrink-0 items-center gap-2 rounded border px-2.5 text-xs transition-all ${
                  active
                    ? 'border-sky-300/70 bg-gradient-to-b from-sky-400/35 to-blue-700/45 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.35)]'
                    : win.minimized
                      ? 'border-white/10 bg-white/5 text-slate-400 hover:bg-white/12 hover:text-slate-200'
                      : 'border-white/20 bg-white/10 text-slate-200 hover:bg-white/18'
                }`}
              >
                <span className="shrink-0">{getWindowIcon(win.kind)}</span>
                <span className="truncate font-medium">{win.title}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Aero System Tray */}
      <div className="flex shrink-0 items-center gap-3 pl-3 border-l border-white/15 text-[11px] text-sky-100">
        <div
          title={`AFS-ULTIMA ${osState.fsDriverVersion} (0xAF240001)`}
          className="hidden md:flex items-center gap-1 text-emerald-300"
        >
          <HardDrive className="h-3.5 w-3.5" />
          <span className="font-mono">AFS-{osState.fsDriverVersion}</span>
        </div>
        <div
          title={netOnline ? '0xAB80 Mesh + netstack.adm ACTIVE' : 'netstack.adm offline'}
          className={`hidden sm:flex items-center gap-1 ${netOnline ? 'text-sky-300' : 'text-amber-400'}`}
        >
          <Network className="h-3.5 w-3.5" />
          <span className="font-mono">0xAB80</span>
        </div>
        <div title="Ring-0 / Ring-3 Capability Isolation Active" className="hidden lg:flex items-center gap-1 text-cyan-300">
          <ShieldCheck className="h-3.5 w-3.5" />
          <span className="font-mono">AKB8</span>
        </div>
        <div className="flex flex-col items-end leading-tight font-mono text-[10px] text-slate-200 pr-1">
          <span>{clock.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
          <span className="text-sky-300/80">Epoch #{osState.epoch}</span>
        </div>
      </div>
    </div>
  );
};
