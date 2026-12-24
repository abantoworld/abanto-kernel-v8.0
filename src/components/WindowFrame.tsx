import React, { useRef } from 'react';
import { Minus, Square, Copy, X } from 'lucide-react';
import { OsWindow, SnapMode, WindowRect } from '../os/wmTypes';

interface WindowFrameProps {
  win: OsWindow;
  isFocused: boolean;
  desktopBounds: { width: number; height: number };
  onFocus: (id: string) => void;
  onClose: (id: string) => void;
  onMinimize: (id: string) => void;
  onMaximizeToggle: (id: string) => void;
  onMove: (id: string, rect: WindowRect, snap?: SnapMode) => void;
  onSnapPreview: (snap: SnapMode) => void;
  icon: React.ReactNode;
  children: React.ReactNode;
}

export const TASKBAR_HEIGHT = 44;
const MIN_W = 340;
const MIN_H = 240;

export const WindowFrame: React.FC<WindowFrameProps> = ({
  win,
  isFocused,
  desktopBounds,
  onFocus,
  onClose,
  onMinimize,
  onMaximizeToggle,
  onMove,
  onSnapPreview,
  icon,
  children,
}) => {
  const dragRef = useRef<{
    startX: number;
    startY: number;
    origRect: WindowRect;
    mode: 'move' | 'resize-r' | 'resize-b' | 'resize-br';
  } | null>(null);

  if (win.minimized) return null;

  const workH = Math.max(300, desktopBounds.height - TASKBAR_HEIGHT);
  const workW = Math.max(400, desktopBounds.width);

  const handleTitleMouseDown = (e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest('button')) return;
    e.preventDefault();
    onFocus(win.id);

    const baseRect = win.maximized
      ? {
          x: Math.max(20, e.clientX - win.savedRect.w / 2),
          y: 8,
          w: win.savedRect.w,
          h: win.savedRect.h,
        }
      : win.rect;

    dragRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      origRect: baseRect,
      mode: 'move',
    };

    const onMouseMove = (ev: MouseEvent) => {
      if (!dragRef.current) return;
      const dx = ev.clientX - dragRef.current.startX;
      const dy = ev.clientY - dragRef.current.startY;
      const nx = Math.max(-dragRef.current.origRect.w + 80, Math.min(workW - 80, dragRef.current.origRect.x + dx));
      const ny = Math.max(0, Math.min(workH - 36, dragRef.current.origRect.y + dy));

      if (ev.clientX <= 12) onSnapPreview('left');
      else if (ev.clientX >= workW - 12) onSnapPreview('right');
      else if (ev.clientY <= 8) onSnapPreview('top');
      else onSnapPreview('none');

      onMove(win.id, { ...dragRef.current.origRect, x: nx, y: ny }, 'none');
    };

    const onMouseUp = (ev: MouseEvent) => {
      window.removeEventListener('mousemove', onMouseMove);
      window.removeEventListener('mouseup', onMouseUp);
      onSnapPreview('none');

      if (ev.clientX <= 12) {
        onMove(win.id, { x: 0, y: 0, w: Math.floor(workW / 2), h: workH }, 'left');
      } else if (ev.clientX >= workW - 12) {
        onMove(
          win.id,
          { x: Math.floor(workW / 2), y: 0, w: Math.ceil(workW / 2), h: workH },
          'right',
        );
      } else if (ev.clientY <= 8) {
        onMove(win.id, { x: 0, y: 0, w: workW, h: workH }, 'top');
      }
      dragRef.current = null;
    };

    window.addEventListener('mousemove', onMouseMove);
    window.addEventListener('mouseup', onMouseUp);
  };

  const handleResizeMouseDown = (
    e: React.MouseEvent,
    mode: 'resize-r' | 'resize-b' | 'resize-br',
  ) => {
    e.preventDefault();
    e.stopPropagation();
    onFocus(win.id);
    dragRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      origRect: win.rect,
      mode,
    };

    const onMouseMove = (ev: MouseEvent) => {
      if (!dragRef.current) return;
      const dx = ev.clientX - dragRef.current.startX;
      const dy = ev.clientY - dragRef.current.startY;
      const nextW =
        mode === 'resize-b'
          ? dragRef.current.origRect.w
          : Math.max(MIN_W, Math.min(workW - dragRef.current.origRect.x, dragRef.current.origRect.w + dx));
      const nextH =
        mode === 'resize-r'
          ? dragRef.current.origRect.h
          : Math.max(MIN_H, Math.min(workH - dragRef.current.origRect.y, dragRef.current.origRect.h + dy));
      onMove(win.id, { ...dragRef.current.origRect, w: nextW, h: nextH }, 'none');
    };

    const onMouseUp = () => {
      window.removeEventListener('mousemove', onMouseMove);
      window.removeEventListener('mouseup', onMouseUp);
      dragRef.current = null;
    };

    window.addEventListener('mousemove', onMouseMove);
    window.addEventListener('mouseup', onMouseUp);
  };

  return (
    <div
      onMouseDown={() => onFocus(win.id)}
      style={{
        left: win.rect.x,
        top: win.rect.y,
        width: win.rect.w,
        height: win.rect.h,
        zIndex: win.zIndex,
      }}
      className={`fixed flex flex-col overflow-hidden rounded-lg transition-shadow duration-150 ${
        isFocused
          ? 'border border-sky-300/65 shadow-[0_18px_50px_rgba(2,12,30,0.75),inset_0_1px_0_rgba(255,255,255,0.45)]'
          : 'border border-sky-200/30 shadow-[0_10px_30px_rgba(2,12,30,0.5)]'
      } bg-[#0b1f3d]/82 backdrop-blur-xl`}
    >
      {/* Aero Glass Title Bar */}
      <div
        onMouseDown={handleTitleMouseDown}
        onDoubleClick={() => onMaximizeToggle(win.id)}
        className={`relative flex h-8 shrink-0 items-center justify-between px-2.5 select-none cursor-default ${
          isFocused
            ? 'bg-gradient-to-b from-sky-400/35 via-blue-600/30 to-slate-900/55 border-b border-sky-300/30'
            : 'bg-gradient-to-b from-slate-500/25 via-slate-700/25 to-slate-900/45 border-b border-white/10'
        }`}
      >
        <div className="pointer-events-none absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-transparent via-white/60 to-transparent" />
        <div className="flex items-center gap-2 min-w-0">
          <span className="flex h-4 w-4 shrink-0 items-center justify-center">{icon}</span>
          <span className="truncate text-xs font-medium tracking-wide text-slate-100 drop-shadow">
            {win.title}
          </span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            title="Minimize"
            onClick={(e) => {
              e.stopPropagation();
              onMinimize(win.id);
            }}
            className="flex h-5 w-7 items-center justify-center rounded border border-white/15 bg-white/10 text-slate-200 hover:bg-sky-400/30 hover:text-white transition-colors"
          >
            <Minus className="h-3 w-3" />
          </button>
          <button
            type="button"
            title={win.maximized ? 'Restore' : 'Maximize'}
            onClick={(e) => {
              e.stopPropagation();
              onMaximizeToggle(win.id);
            }}
            className="flex h-5 w-7 items-center justify-center rounded border border-white/15 bg-white/10 text-slate-200 hover:bg-sky-400/30 hover:text-white transition-colors"
          >
            {win.maximized ? <Copy className="h-2.5 w-2.5" /> : <Square className="h-2.5 w-2.5" />}
          </button>
          <button
            type="button"
            title="Close"
            onClick={(e) => {
              e.stopPropagation();
              onClose(win.id);
            }}
            className="flex h-5 w-8 items-center justify-center rounded border border-red-300/30 bg-gradient-to-b from-red-500/80 to-red-700/90 text-white hover:from-red-400 hover:to-red-600 transition-colors"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Window Content */}
      <div className="relative flex-1 min-h-0 overflow-hidden bg-[#08152b]/95">{children}</div>

      {/* Resize Handles */}
      {!win.maximized && (
        <>
          <div
            onMouseDown={(e) => handleResizeMouseDown(e, 'resize-r')}
            className="absolute right-0 top-8 bottom-3 w-1.5 cursor-ew-resize"
          />
          <div
            onMouseDown={(e) => handleResizeMouseDown(e, 'resize-b')}
            className="absolute bottom-0 left-2 right-3 h-1.5 cursor-ns-resize"
          />
          <div
            onMouseDown={(e) => handleResizeMouseDown(e, 'resize-br')}
            className="absolute bottom-0 right-0 h-3 w-3 cursor-nwse-resize"
          />
        </>
      )}
    </div>
  );
};
