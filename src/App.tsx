import React, { useEffect, useRef, useState } from 'react';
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
  Terminal,
} from 'lucide-react';
import { ApmCenterApp, ApmTab } from './components/ApmCenterApp';
import { ArchitectureApp } from './components/ArchitectureApp';
import { BrowserApp } from './components/BrowserApp';
import { ExplorerApp } from './components/ExplorerApp';
import { KeyboardApp } from './components/KeyboardApp';
import { StartMenu } from './components/StartMenu';
import { Taskbar } from './components/Taskbar';
import { TerminalApp } from './components/TerminalApp';
import { VideoPlayerApp } from './components/VideoPlayerApp';
import { TASKBAR_HEIGHT, WindowFrame } from './components/WindowFrame';
import { createInitialOsState } from './os/engine';
import { OsSystemState } from './os/types';
import { DesktopIconItem, OsWindow, SnapMode, WindowKind, WindowRect } from './os/wmTypes';

const INITIAL_ICONS: DesktopIconItem[] = [
  { id: 'ic-term', kind: 'terminal', label: 'Terminal', sublabel: 'abanto-os>', x: 20, y: 20 },
  { id: 'ic-exp', kind: 'explorer', label: 'Explorer', sublabel: 'abanto://', x: 20, y: 112 },
  { id: 'ic-apm', kind: 'apm', label: 'APM Center', sublabel: '.adm / .aep', x: 20, y: 204, apmTab: 'ALL' },
  { id: 'ic-dev', kind: 'apm', label: 'Device Mgr', sublabel: 'PCI / IRQ', x: 20, y: 296, apmTab: 'DeviceMgr' },
  { id: 'ic-chr', kind: 'chrome', label: 'Chrome', sublabel: 'chrome.aep', x: 116, y: 20 },
  { id: 'ic-ff', kind: 'firefox', label: 'Firefox', sublabel: 'firefox.aep', x: 116, y: 112 },
  { id: 'ic-vid', kind: 'videoplayer', label: 'VideoPlayer', sublabel: 'ASBC Ring', x: 116, y: 204 },
  { id: 'ic-kbd', kind: 'keyboard', label: 'Keyboard', sublabel: 'keyboard.aep', x: 116, y: 296 },
  { id: 'ic-arch', kind: 'architecture', label: 'Tier 0-6', sublabel: 'AKB8 / Kani', x: 20, y: 388 },
];

function getDefaultWindowSpec(
  kind: WindowKind,
  bounds: { width: number; height: number },
  offsetIndex: number,
  apmTab?: ApmTab,
): { title: string; rect: WindowRect } {
  const cascade = (offsetIndex % 6) * 26;
  const maxW = Math.max(420, bounds.width - 60);
  const maxH = Math.max(300, bounds.height - TASKBAR_HEIGHT - 40);

  switch (kind) {
    case 'terminal':
      return {
        title: 'Asutra Terminal — abanto-os.aos',
        rect: { x: 220 + cascade, y: 36 + cascade, w: Math.min(720, maxW), h: Math.min(440, maxH) },
      };
    case 'explorer':
      return {
        title: 'Abanto Explorer — abanto:// & usb0://',
        rect: { x: 250 + cascade, y: 54 + cascade, w: Math.min(760, maxW), h: Math.min(460, maxH) },
      };
    case 'apm':
      return {
        title: apmTab === 'DeviceMgr' ? 'Device Manager — Ring-3 Sandboxes' : 'APM Package & Module Center',
        rect: { x: 210 + cascade, y: 44 + cascade, w: Math.min(780, maxW), h: Math.min(480, maxH) },
      };
    case 'chrome':
      return {
        title: 'Abanto Chrome — chrome.aep (Zero-HW)',
        rect: { x: 260 + cascade, y: 48 + cascade, w: Math.min(740, maxW), h: Math.min(470, maxH) },
      };
    case 'firefox':
      return {
        title: 'Abanto Firefox — firefox.aep (Zero-HW)',
        rect: { x: 280 + cascade, y: 64 + cascade, w: Math.min(740, maxW), h: Math.min(470, maxH) },
      };
    case 'videoplayer':
      return {
        title: 'ASUTRA VideoPlayer — videoplayer.aep',
        rect: { x: 300 + cascade, y: 76 + cascade, w: Math.min(560, maxW), h: Math.min(380, maxH) },
      };
    case 'keyboard':
      return {
        title: 'On-Screen Keyboard — keyboard.aep',
        rect: { x: 240 + cascade, y: Math.max(40, maxH - 240), w: Math.min(580, maxW), h: 230 },
      };
    case 'architecture':
      return {
        title: 'ABANTO-KERNEL v8.0 — Tier 0-6 Architecture & ABI',
        rect: { x: 230 + cascade, y: 40 + cascade, w: Math.min(780, maxW), h: Math.min(510, maxH) },
      };
  }
}

export function App() {
  const [osState, setOsState] = useState<OsSystemState>(() => createInitialOsState());
  const [bounds, setBounds] = useState(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1280,
    height: typeof window !== 'undefined' ? window.innerHeight : 768,
  }));

  const [icons, setIcons] = useState<DesktopIconItem[]>(INITIAL_ICONS);
  const [selectedIconId, setSelectedIconId] = useState<string | null>(null);
  const [startMenuOpen, setStartMenuOpen] = useState(false);
  const [snapPreview, setSnapPreview] = useState<SnapMode>('none');
  const [oskSignal, setOskSignal] = useState<{ seq: number; key: string } | null>(null);

  const zCounterRef = useRef(20);
  const winSeqRef = useRef(2);
  const iconDragRef = useRef<{
    id: string;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null>(null);

  const [windows, setWindows] = useState<OsWindow[]>(() => [
    {
      id: 'win-init-term',
      kind: 'terminal',
      title: 'Asutra Terminal — abanto-os.aos',
      rect: {
        x: 224,
        y: 36,
        w: Math.min(720, (typeof window !== 'undefined' ? window.innerWidth : 1280) - 260),
        h: Math.min(430, (typeof window !== 'undefined' ? window.innerHeight : 768) - 110),
      },
      savedRect: { x: 224, y: 36, w: 720, h: 430 },
      minimized: false,
      maximized: false,
      snap: 'none',
      zIndex: 10,
    },
  ]);

  const [focusedId, setFocusedId] = useState<string | null>('win-init-term');

  useEffect(() => {
    const onResize = () => {
      setBounds({ width: window.innerWidth, height: window.innerHeight });
    };
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // Handle restart animation
  useEffect(() => {
    if (osState.powerState === 'restarting') {
      const t = setTimeout(() => {
        setOsState(createInitialOsState());
      }, 1400);
      return () => clearTimeout(t);
    }
  }, [osState.powerState]);

  const getWindowIcon = (kind: WindowKind) => {
    switch (kind) {
      case 'terminal':
        return <Terminal className="h-4 w-4 text-emerald-400" />;
      case 'explorer':
        return <FolderOpen className="h-4 w-4 text-amber-300" />;
      case 'apm':
        return <Package className="h-4 w-4 text-sky-300" />;
      case 'chrome':
        return <Globe className="h-4 w-4 text-blue-400" />;
      case 'firefox':
        return <Globe className="h-4 w-4 text-orange-400" />;
      case 'videoplayer':
        return <PlaySquare className="h-4 w-4 text-purple-400" />;
      case 'keyboard':
        return <Keyboard className="h-4 w-4 text-slate-200" />;
      case 'architecture':
        return <Layers className="h-4 w-4 text-indigo-300" />;
    }
  };

  const launchWindow = (
    kind: WindowKind,
    opts?: { apmTab?: ApmTab; initialPath?: string },
  ) => {
    const id = `win-${winSeqRef.current++}`;
    const z = ++zCounterRef.current;
    const spec = getDefaultWindowSpec(kind, bounds, windows.length, opts?.apmTab);
    const newWin: OsWindow = {
      id,
      kind,
      title: spec.title,
      rect: spec.rect,
      savedRect: spec.rect,
      minimized: false,
      maximized: false,
      snap: 'none',
      zIndex: z,
      apmTab: opts?.apmTab,
      initialPath: opts?.initialPath,
    };
    setWindows((prev) => [...prev, newWin]);
    setFocusedId(id);
  };

  const launchAppByName = (name: string) => {
    const clean = name.toLowerCase();
    if (clean === 'chrome') launchWindow('chrome');
    else if (clean === 'firefox') launchWindow('firefox');
    else if (clean === 'videoplayer') launchWindow('videoplayer');
    else if (clean === 'keyboard') launchWindow('keyboard');
    else launchWindow('apm', { apmTab: 'apps' });
  };

  const focusWindow = (id: string) => {
    const z = ++zCounterRef.current;
    setWindows((prev) =>
      prev.map((w) => (w.id === id ? { ...w, minimized: false, zIndex: z } : w)),
    );
    setFocusedId(id);
  };

  const closeWindow = (id: string) => {
    setWindows((prev) => prev.filter((w) => w.id !== id));
    if (focusedId === id) {
      setFocusedId(null);
    }
  };

  const minimizeWindow = (id: string) => {
    setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, minimized: true } : w)));
    if (focusedId === id) {
      setFocusedId(null);
    }
  };

  const toggleMaximize = (id: string) => {
    const workH = Math.max(300, bounds.height - TASKBAR_HEIGHT);
    const z = ++zCounterRef.current;
    setWindows((prev) =>
      prev.map((w) => {
        if (w.id !== id) return w;
        if (w.maximized) {
          return { ...w, maximized: false, snap: 'none', rect: w.savedRect, zIndex: z };
        }
        return {
          ...w,
          maximized: true,
          snap: 'top',
          savedRect: w.rect,
          rect: { x: 0, y: 0, w: bounds.width, h: workH },
          zIndex: z,
        };
      }),
    );
    setFocusedId(id);
  };

  const moveWindow = (id: string, rect: WindowRect, snap: SnapMode = 'none') => {
    setWindows((prev) =>
      prev.map((w) => {
        if (w.id !== id) return w;
        return {
          ...w,
          rect,
          snap,
          maximized: snap === 'top',
          savedRect: snap === 'none' && !w.maximized ? rect : w.savedRect,
        };
      }),
    );
  };

  const handleTaskbarClick = (id: string) => {
    const target = windows.find((w) => w.id === id);
    if (!target) return;
    if (target.minimized || focusedId !== id) {
      focusWindow(id);
    } else {
      minimizeWindow(id);
    }
  };

  const handleIconMouseDown = (e: React.MouseEvent, ic: DesktopIconItem) => {
    e.stopPropagation();
    setStartMenuOpen(false);
    setSelectedIconId(ic.id);
    iconDragRef.current = {
      id: ic.id,
      startX: e.clientX,
      startY: e.clientY,
      origX: ic.x,
      origY: ic.y,
      moved: false,
    };

    const onMove = (ev: MouseEvent) => {
      if (!iconDragRef.current) return;
      const dx = ev.clientX - iconDragRef.current.startX;
      const dy = ev.clientY - iconDragRef.current.startY;
      if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
        iconDragRef.current.moved = true;
      }
      if (iconDragRef.current.moved) {
        const nx = Math.max(8, Math.min(bounds.width - 96, iconDragRef.current.origX + dx));
        const ny = Math.max(8, Math.min(bounds.height - TASKBAR_HEIGHT - 88, iconDragRef.current.origY + dy));
        const dragId = iconDragRef.current.id;
        setIcons((prev) => prev.map((item) => (item.id === dragId ? { ...item, x: nx, y: ny } : item)));
      }
    };

    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      iconDragRef.current = null;
    };

    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const handleOskKey = (key: string) => {
    setOskSignal((prev) => ({ seq: (prev?.seq ?? 0) + 1, key }));
  };

  // Power state overlays (ACPI S3 Sleep / Restart / Power Off)
  if (osState.powerState !== 'running') {
    return (
      <div className="fixed inset-0 flex flex-col items-center justify-center bg-[#040a16] text-slate-100 gap-4">
        <Cpu className="h-12 w-12 text-sky-400 animate-pulse" />
        <h1 className="text-xl font-bold tracking-wide">
          {osState.powerState === 'restarting'
            ? 'ABANTO-KERNEL v8.0 — Restarting via acpi_power.adm...'
            : osState.powerState === 'sleeping'
              ? 'ABANTO-KERNEL v8.0 — ACPI S3 Sleep'
              : 'ABANTO-KERNEL v8.0 — System Powered Off'}
        </h1>
        {osState.powerState !== 'restarting' && (
          <button
            type="button"
            onClick={() =>
              setOsState((prev) =>
                osState.powerState === 'off'
                  ? createInitialOsState()
                  : { ...prev, powerState: 'running' },
              )
            }
            className="flex items-center gap-2 rounded-full border border-sky-400/50 bg-sky-600/30 px-5 py-2 text-sm font-semibold text-white hover:bg-sky-500/50"
          >
            {osState.powerState === 'off' ? <Power className="h-4 w-4" /> : <RotateCcw className="h-4 w-4" />}
            {osState.powerState === 'off' ? 'Power On ABANTO-KERNEL v8.0' : 'Wake from ACPI S3 Sleep'}
          </button>
        )}
      </div>
    );
  }

  return (
    <div
      onMouseDown={() => {
        setSelectedIconId(null);
        setStartMenuOpen(false);
      }}
      className="relative h-screen w-screen overflow-hidden bg-gradient-to-br from-[#0D2E5C] via-[#091D3A] to-[#061224]"
    >
      {/* Windows 7 Aero Sapphire Glow Backdrop */}
      <div className="pointer-events-none absolute inset-0 overflow-hidden">
        <div className="absolute left-1/5 top-1/8 h-[60%] w-[60%] rounded-full bg-sky-500/15 blur-[110px]" />
        <div className="absolute -bottom-24 inset-x-0 h-56 bg-gradient-to-t from-[#051020]/90 to-transparent" />
        <div className="absolute right-5 top-4 text-right font-mono text-[11px] tracking-wider text-sky-300/75">
          <div>ABANTO-KERNEL v8.0 AERO GLASS</div>
          <div className="text-[10px] text-sky-400/55">
            ASUTRA-GUI (AUI8) · AFS-{osState.fsDriverVersion} · 0xAB80 MESH
          </div>
        </div>
      </div>

      {/* Aero Snap Ghost Preview */}
      {snapPreview !== 'none' && (
        <div
          style={{
            left: snapPreview === 'right' ? bounds.width / 2 : 0,
            top: 0,
            width: snapPreview === 'top' ? bounds.width : bounds.width / 2,
            height: bounds.height - TASKBAR_HEIGHT,
          }}
          className="pointer-events-none fixed z-[9990] rounded-lg border-2 border-sky-300/70 bg-sky-400/20 backdrop-blur-sm transition-all duration-100"
        />
      )}

      {/* Draggable Desktop Icons */}
      {icons.map((ic) => {
        const selected = selectedIconId === ic.id;
        return (
          <button
            key={ic.id}
            type="button"
            style={{ left: ic.x, top: ic.y }}
            onMouseDown={(e) => handleIconMouseDown(e, ic)}
            onDoubleClick={(e) => {
              e.stopPropagation();
              launchWindow(ic.kind, { apmTab: ic.apmTab });
            }}
            className={`fixed z-1 flex w-22 flex-col items-center gap-1 rounded-lg border p-2 text-center transition-colors ${
              selected
                ? 'border-sky-300/75 bg-sky-500/35 shadow-[0_0_16px_rgba(56,189,248,0.35)]'
                : 'border-white/10 bg-[#0b1e3b]/45 hover:border-sky-300/40 hover:bg-sky-500/20'
            } backdrop-blur-md`}
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-white/20 bg-slate-900/75 shadow-inner">
              {getWindowIcon(ic.kind)}
            </div>
            <span className="text-[11px] font-semibold leading-tight text-white drop-shadow">
              {ic.label}
            </span>
            <span className="font-mono text-[9px] text-sky-200/75">{ic.sublabel}</span>
          </button>
        );
      })}

      {/* Floating Aero Glass Windows */}
      {windows.map((win) => (
        <WindowFrame
          key={win.id}
          win={win}
          isFocused={focusedId === win.id}
          desktopBounds={bounds}
          onFocus={focusWindow}
          onClose={closeWindow}
          onMinimize={minimizeWindow}
          onMaximizeToggle={toggleMaximize}
          onMove={moveWindow}
          onSnapPreview={setSnapPreview}
          icon={getWindowIcon(win.kind)}
        >
          {win.kind === 'terminal' && (
            <TerminalApp
              osState={osState}
              setOsState={setOsState}
              onLaunchAppByName={launchAppByName}
              oskKeySignal={oskSignal}
              isFocused={focusedId === win.id}
            />
          )}
          {win.kind === 'explorer' && (
            <ExplorerApp
              osState={osState}
              setOsState={setOsState}
              initialPath={win.initialPath}
              onLaunchAppByName={launchAppByName}
            />
          )}
          {win.kind === 'apm' && (
            <ApmCenterApp
              osState={osState}
              setOsState={setOsState}
              initialTab={win.apmTab}
              onLaunchAppByName={launchAppByName}
            />
          )}
          {win.kind === 'chrome' && (
            <BrowserApp variant="chrome" osState={osState} setOsState={setOsState} />
          )}
          {win.kind === 'firefox' && (
            <BrowserApp variant="firefox" osState={osState} setOsState={setOsState} />
          )}
          {win.kind === 'videoplayer' && <VideoPlayerApp />}
          {win.kind === 'keyboard' && <KeyboardApp onKeyPress={handleOskKey} />}
          {win.kind === 'architecture' && <ArchitectureApp />}
        </WindowFrame>
      ))}

      {/* Start Menu & Taskbar */}
      <div onMouseDown={(e) => e.stopPropagation()}>
        <StartMenu
          open={startMenuOpen}
          osState={osState}
          onLaunch={launchWindow}
          onPowerAction={(mode) =>
            setOsState((prev) => ({
              ...prev,
              powerState: mode === 'restart' ? 'restarting' : mode === 'sleep' ? 'sleeping' : 'off',
            }))
          }
          onClose={() => setStartMenuOpen(false)}
        />
        <Taskbar
          windows={windows}
          focusedId={focusedId}
          startMenuOpen={startMenuOpen}
          osState={osState}
          onToggleStartMenu={() => setStartMenuOpen((o) => !o)}
          onWindowClick={handleTaskbarClick}
          getWindowIcon={getWindowIcon}
        />
      </div>
    </div>
  );
}

export default App;
