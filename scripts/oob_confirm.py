"""Out-of-band (OOB) native human confirmation prompt.

Runs in a dedicated short-lived subprocess so tkinter executes strictly on the
OS main thread (preventing macOS AppKit crashes and Tcl cross-thread corruption)
and stays completely outside both the browser DOM and the LLM CLI channel.
Fails closed (returns False) if no interactive GUI display is available.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

ConfirmCallback = Callable[[str, str], bool]

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def sanitize_untrusted_label(text: str, max_len: int = 160) -> str:
    """Flatten newlines and strip control chars so page text cannot spoof dialog lines."""
    cleaned = _CONTROL_RE.sub("", text or "")
    cleaned = " ".join(cleaned.splitlines()).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return cleaned


def _show_dialog_main_thread(title: str, detail: str) -> int:
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        root.lift()
        root.focus_force()
        approved = bool(
            messagebox.askyesno(
                title=f"PassGuard Security Gate — {sanitize_untrusted_label(title, 80)}",
                message=detail,
                default=messagebox.NO,
                parent=root,
            )
        )
        root.destroy()
        return 0 if approved else 1
    except Exception:
        return 1


def native_oob_confirm(title: str, detail: str, timeout: int = 120) -> bool:
    """Spawn an isolated native OS confirmation dialog subprocess.

    Returns True only if a human explicitly clicks Yes (exit code 0).
    Fails closed (False) on timeout, headless systems, or errors.
    """
    try:
        proc = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--dialog",
                "--title",
                title,
                "--detail",
                detail,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _main() -> int:
    parser = argparse.ArgumentParser(description="PassGuard OOB Confirmation Dialog")
    parser.add_argument("--dialog", action="store_true", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--detail", required=True)
    args = parser.parse_args()
    return _show_dialog_main_thread(args.title, args.detail)


if __name__ == "__main__":
    raise SystemExit(_main())
