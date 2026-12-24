import React, { useState } from 'react';
import { Delete, CornerDownLeft } from 'lucide-react';

interface KeyboardAppProps {
  onKeyPress: (key: string) => void;
}

const ROWS = [
  ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', 'BACKSPACE'],
  ['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '/', ':'],
  ['a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', '.', '_', 'ENTER'],
  ['SHIFT', 'z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '?', 'SPACE'],
];

export const KeyboardApp: React.FC<KeyboardAppProps> = ({ onKeyPress }) => {
  const [shift, setShift] = useState(false);

  const handleTap = (k: string) => {
    if (k === 'SHIFT') {
      setShift((s) => !s);
      return;
    }
    if (k === 'ENTER' || k === 'BACKSPACE' || k === 'SPACE') {
      onKeyPress(k);
      return;
    }
    const out = shift ? k.toUpperCase() : k;
    onKeyPress(out);
    if (shift) setShift(false);
  };

  return (
    <div className="flex h-full flex-col justify-between bg-[#071426] p-3 text-xs text-slate-100">
      <div className="flex items-center justify-between text-[11px] text-sky-300/90 font-mono">
        <span>keyboard.aep · AsutraInputRing</span>
        <span>Click keys to type into Terminal</span>
      </div>
      <div className="space-y-1.5 my-auto">
        {ROWS.map((row, idx) => (
          <div key={idx} className="flex items-center justify-center gap-1">
            {row.map((k) => {
              const wide = k === 'SPACE' ? 'flex-1 max-w-[180px]' : k === 'ENTER' || k === 'BACKSPACE' || k === 'SHIFT' ? 'px-2.5' : 'w-8';
              const activeShift = k === 'SHIFT' && shift;
              return (
                <button
                  key={k}
                  type="button"
                  onClick={() => handleTap(k)}
                  className={`flex h-8 ${wide} items-center justify-center rounded border transition-colors font-mono text-[11px] ${
                    activeShift
                      ? 'border-sky-300 bg-sky-500/45 text-white'
                      : 'border-sky-300/25 bg-[#0f294e] hover:bg-sky-500/35 active:bg-sky-400/50'
                  }`}
                >
                  {k === 'BACKSPACE' ? (
                    <Delete className="h-3.5 w-3.5" />
                  ) : k === 'ENTER' ? (
                    <CornerDownLeft className="h-3.5 w-3.5" />
                  ) : k === 'SPACE' ? (
                    'SPACE'
                  ) : k === 'SHIFT' ? (
                    'SHIFT'
                  ) : shift ? (
                    k.toUpperCase()
                  ) : (
                    k
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
};
