export type WindowKind =
  | 'terminal'
  | 'explorer'
  | 'apm'
  | 'chrome'
  | 'firefox'
  | 'videoplayer'
  | 'keyboard'
  | 'architecture';

export type SnapMode = 'none' | 'left' | 'right' | 'top';

export interface WindowRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface OsWindow {
  id: string;
  kind: WindowKind;
  title: string;
  rect: WindowRect;
  savedRect: WindowRect;
  minimized: boolean;
  maximized: boolean;
  snap: SnapMode;
  zIndex: number;
  initialPath?: string;
  apmTab?: 'ALL' | 'samples' | 'system/drivers' | 'apps' | 'DeviceMgr';
}

export interface DesktopIconItem {
  id: string;
  kind: WindowKind;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  apmTab?: 'ALL' | 'samples' | 'system/drivers' | 'apps' | 'DeviceMgr';
}
