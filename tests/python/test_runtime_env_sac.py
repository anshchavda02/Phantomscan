"""Unit tests for Windows Smart App Control runtime compatibility and scanner fallbacks."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from phantomscan import engines, runtime_env, scanners  # noqa: E402


def _make_pe32_plus(*, signed: bool) -> bytes:
    """Build a minimal synthetic PE32+ header buffer for Authenticode checks."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    pe_offset = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    opt_offset = pe_offset + 24
    struct.pack_into("<H", buf, opt_offset, 0x20B)  # PE32+
    sec_dir_offset = opt_offset + 112 + (4 * 8)
    if signed:
        struct.pack_into("<II", buf, sec_dir_offset, 0x4000, 0x1200)
    else:
        struct.pack_into("<II", buf, sec_dir_offset, 0, 0)
    return bytes(buf)


def test_pe_has_authenticode_signed_vs_unsigned(tmp_path: Path) -> None:
    unsigned_exe = tmp_path / "unsigned.exe"
    signed_exe = tmp_path / "signed.exe"
    non_pe = tmp_path / "script.sh"

    unsigned_exe.write_bytes(_make_pe32_plus(signed=False))
    signed_exe.write_bytes(_make_pe32_plus(signed=True))
    non_pe.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    assert runtime_env.pe_has_authenticode(unsigned_exe) is False
    assert runtime_env.pe_has_authenticode(signed_exe) is True
    assert runtime_env.pe_has_authenticode(non_pe) is True


def test_should_skip_native_binary_respects_platform_and_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unsigned_exe = tmp_path / "phantomscan-go.exe"
    signed_exe = tmp_path / "signed-tool.exe"
    unsigned_exe.write_bytes(_make_pe32_plus(signed=False))
    signed_exe.write_bytes(_make_pe32_plus(signed=True))

    monkeypatch.setattr(runtime_env.sys, "platform", "win32")
    monkeypatch.setattr(runtime_env, "is_smart_app_control_enforced", lambda: True)

    skip_reason = runtime_env.should_skip_native_binary(unsigned_exe)
    assert skip_reason is not None
    assert "phantomscan-go.exe" in skip_reason

    assert runtime_env.should_skip_native_binary(signed_exe) is None
    assert runtime_env.should_skip_native_binary(tmp_path / "missing.exe") is None

    monkeypatch.setattr(runtime_env.sys, "platform", "linux")
    assert runtime_env.should_skip_native_binary(unsigned_exe) is None


def test_configure_windows_runtime_sets_pure_python_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PHANTOMSCAN_PURE_PYTHON", "1")
    for var in (
        "AIOHTTP_NO_EXTENSIONS",
        "YARL_NO_EXTENSIONS",
        "MULTIDICT_NO_EXTENSIONS",
        "PROPCACHE_NO_EXTENSIONS",
    ):
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setattr(runtime_env, "_CONFIGURED", False)
    monkeypatch.setattr(runtime_env, "_CONFIGURED_PURE_PYTHON", False)

    sentinel = object()
    saved_modules: dict[str, object] = {}
    for key in ("brotli", "brotlicffi", "websockets.speedups"):
        saved_modules[key] = sys.modules.pop(key, sentinel)

    try:
        assert runtime_env.configure_windows_runtime() is True
        assert runtime_env.os.environ["AIOHTTP_NO_EXTENSIONS"] == "1"
        assert runtime_env.os.environ["YARL_NO_EXTENSIONS"] == "1"
        assert runtime_env.os.environ["MULTIDICT_NO_EXTENSIONS"] == "1"
        assert runtime_env.os.environ["PROPCACHE_NO_EXTENSIONS"] == "1"
        assert sys.modules["brotli"] is None
        assert sys.modules["brotlicffi"] is None
        assert sys.modules["websockets.speedups"] is None
    finally:
        for key, prev in saved_modules.items():
            if prev is sentinel:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = prev  # type: ignore[assignment]


def test_run_engine_skips_unsigned_exe_without_spawning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unsigned_exe = tmp_path / "phantomscan-rust.exe"
    unsigned_exe.write_bytes(_make_pe32_plus(signed=False))

    monkeypatch.setattr(runtime_env.sys, "platform", "win32")
    monkeypatch.setattr(runtime_env, "is_smart_app_control_enforced", lambda: True)

    async def _forbid_exec(*args, **kwargs):
        raise AssertionError("create_subprocess_exec must not be called for blocked binaries")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _forbid_exec)

    res = asyncio.run(
        engines.run_engine([str(unsigned_exe), "--help"], {"target": "example.com"}, "rust-tls", "example.com")
    )
    assert res.status == "skipped"
    assert res.warnings
    assert "phantomscan-rust.exe" in res.warnings[0]


def test_python_fallback_scan_ports_suppresses_tarpit_and_auth_challenge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logger = logging.getLogger("test_runtime_env_sac")
    target = scanners.Target(original="https://example.com", scheme="https", host="example.com", port=443)

    # 1. Simulate firewall tarpit: >15 open ports (including risky ports) with empty banners
    async def _fake_tarpit_scan(host: str, port: int, timeout: float = 0.6):
        return {"port": port, "state": "open", "service": "unknown", "banner": ""}

    monkeypatch.setattr(scanners, "_async_scan_one_port", _fake_tarpit_scan)
    tarpit_ports = ",".join(str(p) for p in [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 9200])
    observations, findings = asyncio.run(scanners.scan_ports(target, tarpit_ports, logger))
    assert any(obs.name == "open_tcp_ports" and len(obs.value) >= 18 for obs in observations)
    assert findings == []

    # 2. Simulate Redis auth-challenge banner on port 6379
    async def _fake_redis_auth_scan(host: str, port: int, timeout: float = 0.6):
        if port == 6379:
            return {
                "port": 6379,
                "state": "open",
                "service": "Redis",
                "banner": "-NOAUTH Authentication required.",
            }
        return None

    monkeypatch.setattr(scanners, "_async_scan_one_port", _fake_redis_auth_scan)
    _, auth_findings = asyncio.run(scanners.scan_ports(target, "6379", logger))
    assert len(auth_findings) == 1
    assert auth_findings[0]["severity"] == "info"
