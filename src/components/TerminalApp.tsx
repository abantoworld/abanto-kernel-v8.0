import React, { useEffect, useRef, useState } from 'react';
import { executeCliCommand } from '../os/engine';
import { OsSystemState } from '../os/types';

interface TerminalAppProps {
  osState: OsSystemState;
  setOsState: React.Dispatch<React.SetStateAction<OsSystemState>>;
  onLaunchAppByName: (name: string) => void;
  oskKeySignal: { seq: number; key: string } | null;
  isFocused: boolean;
}

interface TermLine {
  id: number;
  text: string;
  tone: 'prompt' | 'info' | 'ok' | 'err' | 'warn';
}

const INITIAL_LINES: TermLine[] = [
  { id: 1, text: 'ABANTO-KERNEL v8.0 (AKB8 Ring-0) -> ABANTO-OS v8.0 (AOS8 Ring-3)', tone: 'ok' },
  { id: 2, text: 'Strict AFS-Only Boot Gate: nvme0 verified (0xAF240001 3x SB, Horizon 2426)', tone: 'info' },
  { id: 3, text: "Type 'help' for AFS v24/v30, Time-Travel Snapshots, DME2 DB, Mesh, & APM commands.", tone: 'info' },
];

function classifyTone(line: string): TermLine['tone'] {
  if (line.includes('[ERROR]') || line.includes('failed') || line.includes('Unknown')) return 'err';
  if (line.includes('[PASS]') || line.includes('Installed') || line.includes('Live-updated') || line.includes('Launched') || line.includes('Captured')) {
    return 'ok';
  }
  if (line.includes('unavailable') || line.includes('Usage:')) return 'warn';
  return 'info';
}

const QUICK_CMDS = [
  'help',
  'afs status',
  'apm list',
  'apm update abantofs usb0://abantofs_v25.adm',
  'ls abanto://',
  'snap v8-demo',
  'mesh',
];

export const TerminalApp: React.FC<TerminalAppProps> = ({
  osState,
  setOsState,
  onLaunchAppByName,
  oskKeySignal,
  isFocused,
}) => {
  const [lines, setLines] = useState<TermLine[]>(INITIAL_LINES);
  const [input, setInput] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState<number>(-1);
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const nextIdRef = useRef(10);
  const lastOskSeqRef = useRef(0);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [lines]);

  useEffect(() => {
    if (isFocused) {
      inputRef.current?.focus();
    }
  }, [isFocused]);

  const runCommand = (raw: string) => {
    const trimmed = raw.trim();
    const promptLine: TermLine = {
      id: nextIdRef.current++,
      text: `abanto-os> ${raw}`,
      tone: 'prompt',
    };

    if (!trimmed) {
      setLines((prev) => [...prev, promptLine]);
      return;
    }

    const res = executeCliCommand(osState, trimmed);
    setOsState(res.nextState);
    if (res.launchApp) {
      onLaunchAppByName(res.launchApp);
    }
    setHistory((prev) => [trimmed, ...prev.slice(0, 49)]);
    setHistIdx(-1);

    if (res.clear) {
      setLines([]);
      return;
    }

    const outLines: TermLine[] = res.lines.map((l) => ({
      id: nextIdRef.current++,
      text: l,
      tone: classifyTone(l),
    }));
    setLines((prev) => [...prev, promptLine, ...outLines]);
  };

  useEffect(() => {
    if (!oskKeySignal || oskKeySignal.seq === lastOskSeqRef.current) return;
    lastOskSeqRef.current = oskKeySignal.seq;
    const k = oskKeySignal.key;
    if (k === 'ENTER') {
      const cmd = input;
      setInput('');
      runCommand(cmd);
    } else if (k === 'BACKSPACE') {
      setInput((prev) => prev.slice(0, -1));
    } else if (k === 'SPACE') {
      setInput((prev) => prev + ' ');
    } else if (k.length === 1) {
      setInput((prev) => prev + k);
    }
  });

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const cmd = input;
      setInput('');
      runCommand(cmd);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (history.length > 0) {
        const nextIdx = Math.min(history.length - 1, histIdx + 1);
        setHistIdx(nextIdx);
        setInput(history[nextIdx]);
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (histIdx <= 0) {
        setHistIdx(-1);
        setInput('');
      } else {
        const nextIdx = histIdx - 1;
        setHistIdx(nextIdx);
        setInput(history[nextIdx]);
      }
    }
  };

  return (
    <div
      onClick={() => inputRef.current?.focus()}
      className="flex h-full flex-col bg-[#040c18] font-mono text-xs text-slate-200"
    >
      {/* Quick Command Bar */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-sky-400/20 bg-[#08172e] px-2.5 py-1.5">
        <span className="text-[10px] uppercase tracking-wider text-sky-400/80 mr-1">Quick:</span>
        {QUICK_CMDS.map((q) => (
          <button
            key={q}
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              runCommand(q);
            }}
            className="rounded border border-sky-400/25 bg-sky-500/10 px-1.5 py-0.5 text-[10px] text-sky-200 hover:bg-sky-500/25 transition-colors"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Scrollback */}
      <div className="flex-1 overflow-y-auto p-3 space-y-0.5 leading-relaxed select-text">
        {lines.map((line) => {
          const color =
            line.tone === 'prompt'
              ? 'text-cyan-300 font-semibold'
              : line.tone === 'ok'
                ? 'text-emerald-300'
                : line.tone === 'err'
                  ? 'text-rose-400'
                  : line.tone === 'warn'
                    ? 'text-amber-300'
                    : 'text-slate-200';
          return (
            <pre key={line.id} className={`whitespace-pre-wrap break-words ${color}`}>
              {line.text}
            </pre>
          );
        })}
        <div ref={bottomRef} />
      </div>

      {/* Prompt Input */}
      <div className="flex items-center gap-2 border-t border-sky-400/20 bg-[#071326] px-3 py-2">
        <span className="shrink-0 font-bold text-emerald-400">abanto-os&gt;</span>
        <input
          ref={inputRef}
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Type command (e.g. help, afs verify nvme1, apm list)..."
          className="w-full bg-transparent text-slate-100 outline-none placeholder:text-slate-500"
          spellCheck={false}
          autoComplete="off"
        />
      </div>
    </div>
  );
};
