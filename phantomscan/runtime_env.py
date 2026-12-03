"""Runtime environment helpers for OS execution policy compatibility.

Detects restrictive Windows Application Control / Smart App Control policies and
configures optional C/Cython speedup extensions and native helper binaries to use
PhantomScan's pure-Python fallbacks cleanly without triggering OS block popups.
"""

from __future__ import annotations

import os
from pathlib import Path
import struct
import sys


_CONFIGURED = False
_CONFIGURED_PURE_PYTHON = False


def is_smart_app_control_enforced() -> bool:
    """Return True when Windows Smart App Control is enforced or pure-Python mode is requested."""
    if os.environ.get("PHANTOMSCAN_PURE_PYTHON", "").strip() == "1":
        return True
    if sys.platform != "win32":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\CI\Policy",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "VerifiedAndReputablePolicyState")
            return int(value) == 1
    except Exception:
        return False


def configure_windows_runtime() -> bool:
    """Configure environment before importing aiohttp/websockets under Smart App Control.

    Sets upstream pure-Python flags (`AIOHTTP_NO_EXTENSIONS`, etc.) and disables
    optional unsigned Brotli/WebSocket speedup extensions so Python never calls
    ``LoadLibrary`` on `.pyd` files blocked by Windows Smart App Control.
    """
    global _CONFIGURED, _CONFIGURED_PURE_PYTHON
    if _CONFIGURED:
        return _CONFIGURED_PURE_PYTHON

    _CONFIGURED = True
    if not is_smart_app_control_enforced():
        _CONFIGURED_PURE_PYTHON = False
        return False

    os.environ.setdefault("AIOHTTP_NO_EXTENSIONS", "1")
    os.environ.setdefault("YARL_NO_EXTENSIONS", "1")
    os.environ.setdefault("MULTIDICT_NO_EXTENSIONS", "1")
    os.environ.setdefault("PROPCACHE_NO_EXTENSIONS", "1")

    # Prevent optional unsigned .pyd imports (e.g., _brotli.pyd, websockets.speedups.pyd)
    # from triggering Windows Security "Part of this app has been blocked" dialogs.
    for opt_mod in ("brotli", "brotlicffi", "websockets.speedups"):
        if opt_mod not in sys.modules:
            sys.modules[opt_mod] = None  # type: ignore[assignment]

    _CONFIGURED_PURE_PYTHON = True
    return True


def pe_has_authenticode(binary_path: str | Path) -> bool:
    """Return True if a Windows PE executable contains an embedded Authenticode table."""
    path = Path(binary_path)
    try:
        with path.open("rb") as fh:
            data = fh.read(4096)
    except Exception:
        return True

    if len(data) < 0x40 or data[:2] != b"MZ":
        return True

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return True

    opt_offset = pe_offset + 24
    if opt_offset + 2 > len(data):
        return False
    magic = struct.unpack_from("<H", data, opt_offset)[0]
    if magic == 0x20B:  # PE32+
        sec_dir_offset = opt_offset + 112 + (4 * 8)
    elif magic == 0x10B:  # PE32
        sec_dir_offset = opt_offset + 96 + (4 * 8)
    else:
        return False

    if sec_dir_offset + 8 > len(data):
        return False
    sec_va, sec_size = struct.unpack_from("<II", data, sec_dir_offset)
    return sec_va > 0 and sec_size > 0


def should_skip_native_binary(executable: str | Path) -> str | None:
    """Return a skip reason if executing *executable* would be blocked by Smart App Control."""
    if sys.platform != "win32" or not is_smart_app_control_enforced():
        return None
    path = Path(executable)
    if path.is_file() and path.suffix.lower() == ".exe" and not pe_has_authenticode(path):
        return (
            f"Skipped unsigned native binary '{path.name}' under Windows Smart App Control; "
            "using built-in pure-Python fallback"
        )
    return None
