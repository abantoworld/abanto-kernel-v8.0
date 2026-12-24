import React, { useEffect, useRef, useState } from 'react';
import { Pause, Play, RotateCcw } from 'lucide-react';

export const VideoPlayerApp: React.FC = () => {
  const [playing, setPlaying] = useState(true);
  const [frame, setFrame] = useState(0);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    let raf = 0;
    const render = () => {
      const canvas = canvasRef.current;
      if (canvas) {
        const ctx = canvas.getContext('2d');
        if (ctx) {
          const w = canvas.width;
          const h = canvas.height;
          const t = frame * 0.03;

          const grad = ctx.createLinearGradient(0, 0, w, h);
          grad.addColorStop(0, '#07152c');
          grad.addColorStop(0.5, '#0e356d');
          grad.addColorStop(1, '#091d3a');
          ctx.fillStyle = grad;
          ctx.fillRect(0, 0, w, h);

          // Procedural ASBC spatial rings
          for (let i = 0; i < 6; i++) {
            const cx = w / 2 + Math.cos(t + i * 1.1) * 75;
            const cy = h / 2 + Math.sin(t * 1.3 + i * 0.9) * 40;
            const r = 24 + i * 10 + Math.sin(t * 2 + i) * 6;
            ctx.beginPath();
            ctx.arc(cx, cy, Math.max(4, r), 0, Math.PI * 2);
            ctx.strokeStyle = `hsla(${(195 + i * 24 + frame) % 360}, 85%, 65%, 0.55)`;
            ctx.lineWidth = 2;
            ctx.stroke();
          }

          ctx.fillStyle = '#93c5fd';
          ctx.font = '12px monospace';
          ctx.fillText(`ASUTRA_RING ASBC SHADER STREAM · FENCE #${frame}`, 14, 24);
          ctx.fillStyle = '#6ee7b7';
          ctx.fillText('videoplayer.aep (Zero-HW Sandbox)', 14, h - 14);
        }
      }
      if (playing) {
        setFrame((f) => f + 1);
      }
    };

    if (playing) {
      raf = requestAnimationFrame(render);
    } else {
      render();
    }
    return () => cancelAnimationFrame(raf);
  }, [playing, frame]);

  return (
    <div className="flex h-full flex-col bg-[#040c18] text-xs text-slate-200">
      <div className="relative flex-1 min-h-0 flex items-center justify-center p-2">
        <canvas
          ref={canvasRef}
          width={520}
          height={260}
          className="h-full w-full rounded border border-sky-400/25 object-contain bg-[#061224]"
        />
      </div>
      <div className="flex items-center justify-between border-t border-white/10 bg-[#08172e] px-3 py-2">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setPlaying((p) => !p)}
            className="flex items-center gap-1 rounded bg-sky-600 px-2.5 py-1 font-semibold text-white hover:bg-sky-500"
          >
            {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {playing ? 'Pause' : 'Play'}
          </button>
          <button
            type="button"
            onClick={() => setFrame(0)}
            className="flex items-center gap-1 rounded border border-white/15 bg-white/10 px-2 py-1 hover:bg-white/20"
          >
            <RotateCcw className="h-3.5 w-3.5" /> Reset
          </button>
        </div>
        <span className="font-mono text-[11px] text-sky-300">
          Ring Fence: {frame} · 60 Hz PresentFlip
        </span>
      </div>
    </div>
  );
};
