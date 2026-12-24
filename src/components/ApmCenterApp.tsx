import React, { useState } from 'react';
import {
  ArrowUpCircle,
  Cpu,
  Download,
  Package,
  Play,
  Shield,
  Trash2,
} from 'lucide-react';
import { installFromUri, removeModule, updateModule } from '../os/engine';
import { OsSystemState } from '../os/types';

export type ApmTab = 'ALL' | 'samples' | 'system/drivers' | 'apps' | 'DeviceMgr';

interface ApmCenterAppProps {
  osState: OsSystemState;
  setOsState: React.Dispatch<React.SetStateAction<OsSystemState>>;
  initialTab?: ApmTab;
  onLaunchAppByName: (name: string) => void;
}

export const ApmCenterApp: React.FC<ApmCenterAppProps> = ({
  osState,
  setOsState,
  initialTab = 'ALL',
  onLaunchAppByName,
}) => {
  const [tab, setTab] = useState<ApmTab>(initialTab);
  const [logBanner, setLogBanner] = useState<string>(
    'Abanto Package & Module Manager (APM) — Hot-Swap ADM8 & Zero-HW AEP8 Sandbox',
  );

  const handleInstall = (uri: string) => {
    const res = installFromUri(osState, uri);
    setOsState(res.state);
    setLogBanner(res.logs.join(' | '));
  };

  const handleUpdate = (name: string, uri: string) => {
    const res = updateModule(osState, name, uri);
    setOsState(res.state);
    setLogBanner(res.logs.join(' | '));
  };

  const handleRemove = (name: string, purge = false) => {
    const res = removeModule(osState, name, purge);
    setOsState(res.state);
    setLogBanner(res.logs.join(' | '));
  };

  const filteredCatalog = osState.catalog.filter((item) => {
    if (tab === 'ALL') return true;
    if (tab === 'samples') return item.uri.startsWith('abanto://samples/') || item.uri.startsWith('usb0://');
    if (tab === 'system/drivers') return item.kind === 'ADM8';
    if (tab === 'apps') return item.kind === 'AEP8';
    return false;
  });

  const tabs: Array<{ id: ApmTab; label: string }> = [
    { id: 'ALL', label: 'ALL' },
    { id: 'samples', label: 'samples' },
    { id: 'system/drivers', label: 'system/drivers' },
    { id: 'apps', label: 'apps' },
    { id: 'DeviceMgr', label: 'DeviceMgr' },
  ];

  return (
    <div className="flex h-full flex-col text-xs text-slate-200">
      {/* Top Tabs + Hot-Swap CTA */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-sky-300/20 bg-[#0b2040] px-3 py-2">
        <div className="flex items-center gap-1">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`rounded px-2.5 py-1 font-medium transition-colors ${
                tab === t.id
                  ? 'border border-sky-300/50 bg-sky-500/30 text-white'
                  : 'border border-transparent text-slate-300 hover:bg-white/10'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => handleUpdate('abantofs', 'usb0://abantofs_v25.adm')}
          className="flex items-center gap-1.5 rounded border border-emerald-400/50 bg-emerald-600/30 px-2.5 py-1 font-semibold text-emerald-200 hover:bg-emerald-500/40"
        >
          <ArrowUpCircle className="h-3.5 w-3.5" />
          Live Hot-Swap abantofs → v25
        </button>
      </div>

      {/* Log Banner */}
      <div className="border-b border-white/10 bg-[#061326] px-3 py-1.5 font-mono text-[11px] text-cyan-300 truncate">
        {logBanner}
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {tab === 'DeviceMgr' ? (
          <>
            <div>
              <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-sky-300">
                <Cpu className="h-3.5 w-3.5" /> Ring-3 Hardware Drivers (.adm / ADM8 — MMIO/DMA/IRQ CR3 Sandbox)
              </h3>
              <div className="overflow-x-auto rounded border border-white/10 bg-[#07152a]">
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="border-b border-white/10 bg-white/5 text-sky-300">
                    <tr>
                      <th className="px-2.5 py-1.5">Slot</th>
                      <th className="px-2.5 py-1.5">Driver</th>
                      <th className="px-2.5 py-1.5">Rev</th>
                      <th className="px-2.5 py-1.5">PCI</th>
                      <th className="px-2.5 py-1.5">IRQ</th>
                      <th className="px-2.5 py-1.5">Capabilities</th>
                      <th className="px-2.5 py-1.5">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5">
                    {osState.drivers.map((d) => (
                      <tr key={d.slot} className="hover:bg-white/5">
                        <td className="px-2.5 py-1.5 text-slate-400">#{d.slot}</td>
                        <td className="px-2.5 py-1.5 font-semibold text-white">{d.name}</td>
                        <td className="px-2.5 py-1.5 text-emerald-300">v{d.rev}</td>
                        <td className="px-2.5 py-1.5">{d.pci}</td>
                        <td className="px-2.5 py-1.5">{d.irq}</td>
                        <td className="px-2.5 py-1.5 text-[10px] text-cyan-200">
                          {d.capabilities.join(', ')}
                        </td>
                        <td className="px-2.5 py-1.5">
                          <div className="flex items-center gap-1">
                            {d.name === 'abantofs.adm' && d.rev !== '25.0' && (
                              <button
                                type="button"
                                onClick={() => handleUpdate('abantofs', 'usb0://abantofs_v25.adm')}
                                className="rounded bg-emerald-600/40 px-1.5 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-500/50"
                              >
                                Update v25
                              </button>
                            )}
                            {d.name === 'audio.adm' && d.rev !== '2.0' && (
                              <button
                                type="button"
                                onClick={() => handleUpdate('audio', 'usb0://audio_v2.adm')}
                                className="rounded bg-emerald-600/40 px-1.5 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-500/50"
                              >
                                Update v2
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleRemove(d.name)}
                              className="rounded bg-rose-600/30 px-1.5 py-0.5 text-[10px] text-rose-200 hover:bg-rose-500/50"
                            >
                              Unload
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-purple-300">
                <Shield className="h-3.5 w-3.5" /> Zero-HW Sandboxed Applications (.aep / AEP8)
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {osState.apps.map((app) => (
                  <div
                    key={app.slot}
                    className="flex items-center justify-between rounded border border-white/10 bg-[#07152a] p-2.5"
                  >
                    <div>
                      <div className="font-mono font-semibold text-white">
                        {app.name}.aep <span className="text-sky-300">v{app.rev}</span>
                      </div>
                      <div className="text-[10px] text-slate-400">
                        RW Sandbox: {app.appdataUri}/ (Zero MMIO/DMA/IRQ)
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => onLaunchAppByName(app.name)}
                        className="flex items-center gap-1 rounded bg-sky-600 px-2 py-1 text-[10px] font-semibold text-white hover:bg-sky-500"
                      >
                        <Play className="h-3 w-3" /> Run
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRemove(app.name, false)}
                        title="Remove binary (keep appdata)"
                        className="rounded bg-rose-600/30 p-1 text-rose-200 hover:bg-rose-500/50"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {filteredCatalog.map((pkg) => {
              const isInstalledDrv =
                pkg.kind === 'ADM8' &&
                osState.drivers.some(
                  (d) => d.name.replace('.adm', '') === pkg.name && d.rev === pkg.rev,
                );
              const isInstalledApp =
                pkg.kind === 'AEP8' && osState.apps.some((a) => a.name === pkg.name);
              const isUsbUpdate = pkg.uri.startsWith('usb0://');

              return (
                <div
                  key={`${pkg.uri}-${pkg.rev}`}
                  className="flex flex-col justify-between rounded-lg border border-sky-300/20 bg-[#091b36] p-3"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Package
                          className={`h-4 w-4 ${
                            pkg.kind === 'ADM8' ? 'text-cyan-300' : 'text-purple-300'
                          }`}
                        />
                        <span className="font-mono font-bold text-white">
                          {pkg.name}.{pkg.kind === 'ADM8' ? 'adm' : 'aep'}
                        </span>
                      </div>
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                          pkg.kind === 'ADM8'
                            ? 'bg-cyan-500/20 text-cyan-200'
                            : 'bg-purple-500/20 text-purple-200'
                        }`}
                      >
                        {pkg.kind} v{pkg.rev}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] text-slate-300">{pkg.description}</p>
                    <div className="mt-1.5 font-mono text-[10px] text-slate-400 truncate">
                      {pkg.uri} · {(pkg.sizeBytes / 1024).toFixed(1)} KiB · id={pkg.id}
                    </div>
                  </div>

                  <div className="mt-3 flex items-center justify-end gap-1.5">
                    {isUsbUpdate ? (
                      <button
                        type="button"
                        onClick={() => handleUpdate(pkg.name, pkg.uri)}
                        className="flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500"
                      >
                        <ArrowUpCircle className="h-3.5 w-3.5" /> Hot-Swap Update
                      </button>
                    ) : isInstalledApp ? (
                      <>
                        <button
                          type="button"
                          onClick={() => onLaunchAppByName(pkg.name)}
                          className="flex items-center gap-1 rounded bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500"
                        >
                          <Play className="h-3.5 w-3.5" /> Run
                        </button>
                        <button
                          type="button"
                          onClick={() => handleRemove(pkg.name, false)}
                          className="rounded border border-rose-400/30 bg-rose-500/20 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/35"
                        >
                          Remove
                        </button>
                      </>
                    ) : isInstalledDrv ? (
                      <span className="rounded border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-1 font-mono text-[10px] text-emerald-300">
                        ACTIVE IN SLOT
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => handleInstall(pkg.uri)}
                        className="flex items-center gap-1 rounded bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500"
                      >
                        <Download className="h-3.5 w-3.5" /> Install
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
