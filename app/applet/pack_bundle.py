#!/usr/bin/env python3
import os
import base64
import hashlib
from pathlib import Path

ROOT = Path("abanto-kernel-v8.0")
EXCLUDE_DIRS = {".git", "target", "node_modules", ".DS_Store"}
EXCLUDE_FILES = {".DS_Store"}

def build_bundle_dict():
    files = {}
    for path in sorted(ROOT.rglob("*")):
        if path.is_file():
            parts = path.relative_to(ROOT).parts
            if any(d in EXCLUDE_DIRS for d in parts) or parts[-1] in EXCLUDE_FILES:
                continue
            rel_str = str(path.relative_to(ROOT))
            # normalize path separators to forward slash
            rel_str = rel_str.replace("\\", "/")
            raw = path.read_bytes()
            size = len(raw)
            sha = hashlib.sha256(raw).hexdigest()
            b64 = base64.b64encode(raw).decode("utf-8")
            files[rel_str] = (size, sha, b64)
    return files

def generate_script(output_path: Path):
    files = build_bundle_dict()
    script_content = f'''#!/usr/bin/env python3
\"\"\"ABANTO-KERNEL v8.0 / v8.1 — Self-Extracting Bare-Metal #![no_std] Rust Workspace Bundle
Features included:
- Fixed Ring-3 enter_ring3 asm! explicit register syntax
- Fixed IRQ0 vector remapping & safe IDT EOI handlers
- Strict AFS-Only boot/install enforcement (0xAF240001 3x SB + 2426 CE descriptor)
- Official URI scheme (AbantoUri): abanto:// and usb0://
- Hot-swappable AbantoFS v24 driver (abantofs.adm)
- Dynamic Auto-ID Service Discovery + abanto-sdk + disk_setup.adm + setup.aep
- Robust GpuCommandRing capability fallback and zero-tear drag compositor

Usage:
  python3 abanto-kernel-v8.0.py init --force --yes
  python3 abanto-kernel-v8.0.py list
  python3 abanto-kernel-v8.0.py verify
\"\"\"

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys
from pathlib import Path

DEFAULT_TARGET_DIR = "abanto-kernel-v8.0"

BUNDLE_FILES: dict[str, tuple[int, str, str]] = {{
'''
    for rel, (size, sha, b64) in files.items():
        script_content += f"    {repr(rel)}: ({size}, {repr(sha)}, {repr(b64)}),\n"

    script_content += '''}}

def cmd_list() -> int:
    print(f"ABANTO-KERNEL v8.0 Bundle Files ({len(BUNDLE_FILES)} files):")
    for rel, (size, sha, _) in sorted(BUNDLE_FILES.items()):
        print(f"  {rel} ({size} bytes, sha256={sha[:12]}...)")
    return 0

def cmd_verify(target_dir: Path | None) -> int:
    errors = 0
    if target_dir and target_dir.exists():
        print(f"[VERIFY] Checking extracted directory '{target_dir}'...")
        for rel, (expected_size, expected_sha, _) in sorted(BUNDLE_FILES.items()):
            p = target_dir / rel
            if not p.exists():
                print(f"[MISSING] {rel}")
                errors += 1
                continue
            raw = p.read_bytes()
            size = len(raw)
            sha = hashlib.sha256(raw).hexdigest()
            if size != expected_size or sha != expected_sha:
                print(f"[CORRUPT] {rel}: expected ({expected_size}, {expected_sha[:12]}...), got ({size}, {sha[:12]}...)")
                errors += 1
    else:
        print(f"[VERIFY] Checking embedded bundle checksums...")
        for rel, (expected_size, expected_sha, b64) in sorted(BUNDLE_FILES.items()):
            raw = base64.b64decode(b64.encode("utf-8"))
            size = len(raw)
            sha = hashlib.sha256(raw).hexdigest()
            if size != expected_size or sha != expected_sha:
                print(f"[CORRUPT EMBEDDED] {rel}")
                errors += 1
    if errors == 0:
        print(f"[VERIFY] OK: {len(BUNDLE_FILES)} files verified successfully.")
        return 0
    else:
        print(f"[VERIFY] FAILED with {errors} error(s).")
        return 1

def cmd_init(target_dir: Path, force: bool = False, yes: bool = False) -> int:
    if target_dir.exists() and any(target_dir.iterdir()) and not force:
        if not yes:
            ans = input(f"Directory '{target_dir}' is not empty. Overwrite? [y/N]: ").strip().lower()
            if ans not in ("y", "yes"):
                print("Aborted.")
                return 1
    target_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    for rel, (size, sha, b64) in BUNDLE_FILES.items():
        raw = base64.b64decode(b64.encode("utf-8"))
        out_path = target_dir / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw)
        if rel.endswith(".sh"):
            os.chmod(out_path, 0o755)
        total += size
    print(f"[INIT] Extracted {len(BUNDLE_FILES)} files ({total} bytes) into '{target_dir}/'.")
    print(f"Next: cd {target_dir} && cargo xtask build --release")
    return 0

def main() -> int:
    parser = argparse.ArgumentParser(description="ABANTO-KERNEL v8.0 self-extracting workspace")
    sub = parser.add_subparsers(dest="command", required=True)
    p_init = sub.add_parser("init", help="Extract workspace files")
    p_init.add_argument("--dir", default=DEFAULT_TARGET_DIR, help="Destination directory")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.add_argument("--yes", action="store_true", help="Skip interactive confirmation")
    sub.add_parser("list", help="List bundled files and checksums")
    p_verify = sub.add_parser("verify", help="Verify embedded or extracted SHA-256 checksums")
    p_verify.add_argument("--dir", default=None, help="Verify extracted directory on disk")
    args = parser.parse_args()
    if args.command == "list":
        return cmd_list()
    if args.command == "verify":
        return cmd_verify(Path(args.dir) if args.dir else None)
    if args.command == "init":
        target = args.dir or DEFAULT_TARGET_DIR or "abanto-kernel-v8.0"
        return cmd_init(Path(target), force=args.force, yes=args.yes)
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
'''
    output_path.write_text(script_content, encoding="utf-8")
    os.chmod(output_path, 0o755)
    print(f"Successfully generated {output_path} with {len(files)} bundled files.")

if __name__ == "__main__":
    generate_script(Path("abanto-kernel-v8.0.py"))
    generate_script(Path("public/abanto-kernel-v8.0.py"))
