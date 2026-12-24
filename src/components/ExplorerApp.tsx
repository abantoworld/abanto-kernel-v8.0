import React, { useState } from 'react';
import {
  ArrowUp,
  FileCode2,
  Folder,
  FolderPlus,
  HardDrive,
  Lock,
  Play,
  Plus,
  Trash2,
  Usb,
} from 'lucide-react';
import {
  getParentAndName,
  installFromUri,
  listChildren,
  vfsMkdir,
  vfsRemove,
  vfsWriteFile,
} from '../os/engine';
import { OsSystemState, VfsNode } from '../os/types';

interface ExplorerAppProps {
  osState: OsSystemState;
  setOsState: React.Dispatch<React.SetStateAction<OsSystemState>>;
  initialPath?: string;
  onLaunchAppByName: (name: string) => void;
}

const SIDEBAR_ROOTS = [
  { label: 'abanto:// (Root)', uri: 'abanto://', icon: 'drive' },
  { label: 'abanto://samples', uri: 'abanto://samples', icon: 'folder' },
  { label: 'abanto://system/drivers', uri: 'abanto://system/drivers', icon: 'folder' },
  { label: 'abanto://apps', uri: 'abanto://apps', icon: 'folder' },
  { label: 'abanto://users', uri: 'abanto://users', icon: 'folder' },
  { label: 'abanto://docs', uri: 'abanto://docs', icon: 'folder' },
  { label: 'usb0:// (Removable)', uri: 'usb0://', icon: 'usb' },
];

export const ExplorerApp: React.FC<ExplorerAppProps> = ({
  osState,
  setOsState,
  initialPath = 'abanto://',
  onLaunchAppByName,
}) => {
  const [cwd, setCwd] = useState(initialPath);
  const [selectedUri, setSelectedUri] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState('AFS-ULTIMA VFS Ready (ChaCha20-Poly1305 AEAD)');
  const [newName, setNewName] = useState('');
  const [createMode, setCreateMode] = useState<'none' | 'folder' | 'file'>('none');

  const items = listChildren(osState.vfs, cwd);
  const selectedNode: VfsNode | undefined = selectedUri ? osState.vfs[selectedUri] : undefined;

  const navigateUp = () => {
    if (cwd === 'abanto://' || cwd === 'usb0://') return;
    const { parentUri } = getParentAndName(cwd);
    setCwd(parentUri);
    setSelectedUri(null);
  };

  const handleItemOpen = (node: VfsNode) => {
    if (node.kind === 'dir') {
      setCwd(node.uri);
      setSelectedUri(null);
      return;
    }
    if (node.name.endsWith('.aep')) {
      const stem = node.name.replace(/\.aep$/, '');
      if (node.uri.startsWith('abanto://apps/')) {
        onLaunchAppByName(stem);
        setStatusMsg(`Launched ${node.uri} in Zero-HW Sandbox`);
      } else {
        const res = installFromUri(osState, node.uri);
        setOsState(res.state);
        setStatusMsg(res.logs[0] ?? `Installed ${node.name}`);
      }
      return;
    }
    if (node.name.endsWith('.adm')) {
      const res = installFromUri(osState, node.uri);
      setOsState(res.state);
      setStatusMsg(res.logs[0] ?? `Loaded ${node.name}`);
    }
  };

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newName.trim().replace(/^\/+/, '');
    if (!clean) return;
    const fullUri = cwd.endsWith('://') ? `${cwd}${clean}` : `${cwd}/${clean}`;
    if (createMode === 'folder') {
      const res = vfsMkdir(osState, fullUri);
      if (res.ok) {
        setOsState(res.state);
        setStatusMsg(`Created directory ${fullUri}`);
      } else {
        setStatusMsg(res.error);
      }
    } else if (createMode === 'file') {
      const res = vfsWriteFile(osState, fullUri, `Created in ASUTRA Explorer at epoch #${osState.epoch + 1}\n`);
      if (res.ok) {
        setOsState(res.state);
        setSelectedUri(fullUri);
        setStatusMsg(`Wrote AEAD file ${fullUri}`);
      } else {
        setStatusMsg(res.error);
      }
    }
    setNewName('');
    setCreateMode('none');
  };

  const handleDelete = (uri: string) => {
    const res = vfsRemove(osState, uri);
    if (res.ok) {
      setOsState(res.state);
      setSelectedUri(null);
      setStatusMsg(`Removed ${uri}`);
    } else {
      setStatusMsg(res.error);
    }
  };

  return (
    <div className="flex h-full flex-col text-xs text-slate-200">
      {/* Toolbar */}
      <div className="flex items-center gap-2 border-b border-sky-300/20 bg-[#0b2040] px-3 py-2">
        <button
          type="button"
          onClick={navigateUp}
          disabled={cwd === 'abanto://' || cwd === 'usb0://'}
          className="flex h-7 items-center gap-1 rounded border border-white/15 bg-white/10 px-2 hover:bg-sky-400/25 disabled:opacity-40"
        >
          <ArrowUp className="h-3.5 w-3.5" /> Up
        </button>
        <div className="flex flex-1 items-center gap-1.5 rounded border border-sky-300/30 bg-[#061326] px-2.5 py-1 font-mono text-[11px] text-sky-200">
          <Lock className="h-3 w-3 text-emerald-400 shrink-0" />
          <span className="truncate">{cwd}</span>
        </div>
        <button
          type="button"
          onClick={() => setCreateMode('folder')}
          className="flex h-7 items-center gap-1 rounded border border-white/15 bg-white/10 px-2 hover:bg-sky-400/25"
        >
          <FolderPlus className="h-3.5 w-3.5 text-amber-300" /> Folder
        </button>
        <button
          type="button"
          onClick={() => setCreateMode('file')}
          className="flex h-7 items-center gap-1 rounded border border-white/15 bg-white/10 px-2 hover:bg-sky-400/25"
        >
          <Plus className="h-3.5 w-3.5 text-emerald-300" /> File
        </button>
      </div>

      {createMode !== 'none' && (
        <form
          onSubmit={handleCreate}
          className="flex items-center gap-2 border-b border-sky-400/25 bg-sky-950/50 px-3 py-1.5"
        >
          <span className="text-sky-200">New {createMode}:</span>
          <input
            type="text"
            autoFocus
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder={createMode === 'folder' ? 'folder_name' : 'notes.txt'}
            className="flex-1 rounded border border-sky-300/30 bg-[#051020] px-2 py-0.5 font-mono text-slate-100 outline-none"
          />
          <button
            type="submit"
            className="rounded bg-sky-600 px-2.5 py-0.5 font-semibold text-white hover:bg-sky-500"
          >
            Create
          </button>
          <button
            type="button"
            onClick={() => {
              setCreateMode('none');
              setNewName('');
            }}
            className="rounded bg-white/10 px-2 py-0.5 text-slate-300 hover:bg-white/20"
          >
            Cancel
          </button>
        </form>
      )}

      {/* Main Split Body */}
      <div className="flex flex-1 min-h-0">
        {/* Sidebar */}
        <div className="w-48 shrink-0 border-r border-white/10 bg-[#07162e] p-2 space-y-1 overflow-y-auto">
          <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-sky-400/80">
            Official URIs
          </div>
          {SIDEBAR_ROOTS.map((r) => (
            <button
              key={r.uri}
              type="button"
              onClick={() => {
                setCwd(r.uri);
                setSelectedUri(null);
              }}
              className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left transition-colors ${
                cwd === r.uri
                  ? 'bg-sky-500/25 text-white border border-sky-400/40'
                  : 'text-slate-300 hover:bg-white/10'
              }`}
            >
              {r.icon === 'drive' ? (
                <HardDrive className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
              ) : r.icon === 'usb' ? (
                <Usb className="h-3.5 w-3.5 text-cyan-300 shrink-0" />
              ) : (
                <Folder className="h-3.5 w-3.5 text-amber-300 shrink-0" />
              )}
              <span className="truncate font-mono text-[11px]">{r.label}</span>
            </button>
          ))}
        </div>

        {/* Directory List */}
        <div className="flex-1 overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="flex h-full items-center justify-center text-slate-500">
              Empty directory ({cwd})
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-1">
              {items.map((node) => {
                const isSel = selectedUri === node.uri;
                return (
                  <div
                    key={node.uri}
                    onClick={() => setSelectedUri(node.uri)}
                    onDoubleClick={() => handleItemOpen(node)}
                    className={`flex items-center justify-between rounded px-2.5 py-1.5 cursor-pointer transition-colors ${
                      isSel
                        ? 'border border-sky-400/60 bg-sky-500/25 text-white'
                        : 'border border-transparent hover:bg-white/8'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {node.kind === 'dir' ? (
                        <Folder className="h-4 w-4 text-amber-300 shrink-0" />
                      ) : (
                        <FileCode2
                          className={`h-4 w-4 shrink-0 ${
                            node.name.endsWith('.adm')
                              ? 'text-cyan-300'
                              : node.name.endsWith('.aep')
                                ? 'text-purple-300'
                                : 'text-slate-300'
                          }`}
                        />
                      )}
                      <span className="truncate font-mono">{node.name}</span>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 text-[11px] text-slate-400 font-mono">
                      <span>{node.kind === 'dir' ? 'DIR' : `${node.sizeBytes} B`}</span>
                      {node.aeadEncrypted && (
                        <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-300">
                          AEAD
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* File Inspector */}
        {selectedNode && (
          <div className="w-64 shrink-0 border-l border-white/10 bg-[#061224] p-3 flex flex-col gap-2 overflow-y-auto">
            <div className="flex items-center justify-between">
              <span className="font-mono font-semibold text-sky-200 truncate">
                {selectedNode.name}
              </span>
              <button
                type="button"
                title="Remove"
                onClick={() => handleDelete(selectedNode.uri)}
                className="rounded p-1 text-rose-400 hover:bg-rose-500/20"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="space-y-1 rounded border border-white/10 bg-black/25 p-2 font-mono text-[10px] text-slate-300">
              <div className="truncate">URI: {selectedNode.uri}</div>
              <div>Kind: {selectedNode.kind.toUpperCase()}</div>
              <div>Epoch: #{selectedNode.epoch}</div>
              <div className="truncate">SHA3: {selectedNode.merkleSha3}</div>
              <div>Cipher: {selectedNode.aeadEncrypted ? 'ChaCha20-Poly1305' : 'Unencrypted USB0'}</div>
            </div>
            {selectedNode.kind === 'file' && (
              <>
                <pre className="flex-1 overflow-auto rounded border border-white/10 bg-black/40 p-2 font-mono text-[10px] text-slate-200 whitespace-pre-wrap">
                  {selectedNode.content}
                </pre>
                {(selectedNode.name.endsWith('.adm') || selectedNode.name.endsWith('.aep')) && (
                  <button
                    type="button"
                    onClick={() => handleItemOpen(selectedNode)}
                    className="flex items-center justify-center gap-1.5 rounded bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500"
                  >
                    <Play className="h-3.5 w-3.5" />
                    {selectedNode.uri.startsWith('abanto://apps/') ? 'Run App' : 'Install / Load'}
                  </button>
                )}
              </>
            )}
          </div>
        )}
      </div>

      {/* Status Bar */}
      <div className="flex items-center justify-between border-t border-white/10 bg-[#051020] px-3 py-1 font-mono text-[10px] text-slate-400">
        <span className="truncate">{statusMsg}</span>
        <span>{items.length} items</span>
      </div>
    </div>
  );
};
