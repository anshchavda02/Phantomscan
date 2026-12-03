"""Real network scanners used when optional engines are unavailable."""

from __future__ import annotations

import asyncio
import ast
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import logging
import socket
import ssl
import time
from typing import Any

from .models import Finding, Observation
from .scope import Target


TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 8888, 27017, 6379, 5432, 9200,
    5601, 2375, 2376, 4443, 8008, 8181, 9090, 9443, 4848, 7001, 7002,
    8161, 61616, 11211, 28017, 50000, 1521, 1433, 5000, 5001, 8069,
    8000, 9000, 9001, 8983, 4444, 587, 465, 389, 636, 2049, 5985, 5986,
    15672, 5672, 1883, 8883, 3000, 3001, 5000, 5601, 7000, 8081, 8082,
    8088, 8090, 8091, 9002, 9201, 9300, 10000, 27018, 27019, 50070,
    50075, 9200, 9300, 11211, 123, 161, 162, 179, 2222, 2323, 2483,
    2484, 3268, 3269, 5353, 5984, 7474, 7687, 9000, 9999, 49152,
]

RISKY_PORTS = {
    23: ("critical", "Telnet is reachable."),
    139: ("high", "NetBIOS is reachable."),
    445: ("high", "SMB is reachable."),
    1433: ("high", "Microsoft SQL Server is reachable."),
    2375: ("critical", "Unauthenticated Docker API port is reachable."),
    2376: ("high", "Docker API TLS port is reachable."),
    3306: ("medium", "MySQL is reachable."),
    5432: ("medium", "PostgreSQL is reachable."),
    5601: ("medium", "Kibana is reachable."),
    6379: ("high", "Redis is reachable."),
    9200: ("high", "Elasticsearch is reachable."),
    11211: ("high", "Memcached is reachable."),
    27017: ("high", "MongoDB is reachable."),
}


async def scan_ports(target: Target, ports_spec: str, logger: logging.Logger) -> tuple[list[Observation], list[dict[str, Any]]]:
    """Run a high-speed asynchronous TCP connect scan with banner grabbing."""
    if target.target_type == "cidr":
        return [Observation("port_scan_skipped", "CIDR host enumeration is not enabled in this build.", "python-portscan")], []
    ports = _parse_ports(ports_spec)
    if target.port and target.port not in ports:
        ports = [target.port] + ports
    logger.info("Scanning %s TCP ports on %s", len(ports), target.host)
    started = time.perf_counter()
    semaphore = asyncio.Semaphore(150)

    async def one(port: int) -> dict[str, Any] | None:
        async with semaphore:
            return await _async_scan_one_port(target.host, port, timeout=0.6)

    results = [item for item in await asyncio.gather(*(one(port) for port in ports)) if item]
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    findings: list[Finding] = []
    # Skip risky-port alerts when >15 open ports report empty banners (firewall/LB tarpit)
    is_tarpit = len(results) > 15 and (sum(1 for r in results if not str(r.get("banner", "")).strip()) * 100 >= len(results) * 80)
    if not is_tarpit:
        for result in results:
            port = int(result["port"])
            if port in RISKY_PORTS:
                severity, note = RISKY_PORTS[port]
                banner_str = str(result.get("banner") or "")
                banner_low = banner_str.lower()
                auth_required = (
                    "-noauth" in banner_low
                    or "authentication required" in banner_low
                    or banner_low.startswith(("http/1.1 401", "http/1.0 401", "http/1.1 403", "http/1.0 403"))
                )
                findings.append(
                    Finding(
                        id=f"OPEN-RISKY-PORT-{port}",
                        title="Risk-sensitive service is reachable",
                        severity="info" if auth_required else severity,  # type: ignore[arg-type]
                        confidence="high",
                        category="network",
                        target=target.host,
                        evidence=f"TCP {port} open. Service={result['service']}. Banner={banner_str or 'none'}",
                        recommendation=(
                            f"Port {port} responded with an authentication challenge/denial. Restrict access to trusted networks only."
                            if auth_required
                            else f"{note} Restrict exposure to trusted networks and verify patch/authentication state."
                        ),
                    )
                )
    logger.info("Port scan complete: %s open ports in %sms", len(results), elapsed_ms)
    return [
        Observation("open_tcp_ports", [item["port"] for item in results], "python-portscan"),
        Observation("port_scan_results", results, "python-portscan"),
        Observation("port_scan_duration_ms", elapsed_ms, "python-portscan"),
    ], [item.to_dict() for item in findings]


async def _async_scan_one_port(host: str, port: int, timeout: float = 0.6) -> dict[str, Any] | None:
    """Non-blocking TCP connect check using native asyncio socket."""
    try:
        connect_coro = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(connect_coro, timeout=timeout)
        banner = ""
        try:
            probes = {
                80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
                8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
            }
            probe = probes.get(port, b"")
            if probe:
                writer.write(probe)
                await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=0.3)
            banner = data.decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        return {
            "port": port,
            "state": "open",
            "service": _identify_service(port, banner),
            "banner": banner[:200],
        }
    except Exception:
        return None


async def inspect_tls(target: Target, logger: logging.Logger) -> tuple[list[Observation], list[dict[str, Any]]]:
    """Perform a real TLS handshake and certificate inspection."""
    if target.target_type == "cidr":
        return [Observation("tls_skipped", "CIDR target", "python-tls")], []
    if target.scheme == "http" and target.is_local:
        return [Observation("tls_skipped", "Plaintext HTTP local target", "python-tls")], []
    tls_port = target.port if (target.port and target.scheme == "https") else 443
    logger.info("Inspecting TLS on %s:%s", target.host, tls_port)
    started = time.perf_counter()
    try:
        result = await asyncio.to_thread(_inspect_tls_blocking, target.host, tls_port, 2.5)
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        logger.warning("TLS inspection failed for %s: %s", target.host, exc)
        logger.debug("TLS inspection failure details: %r", exc)
        return [Observation("tls_error", str(exc), "python-tls")], [
            Finding(
                id="TLS-INSPECTION-FAILED",
                title="TLS service could not be verified",
                severity="info",
                confidence="high",
                category="ssl",
                target=target.host,
                evidence=f"TLS handshake to {target.host}:443 failed: {exc}",
                recommendation="Confirm whether HTTPS is expected and reachable from the assessment network.",
            ).to_dict()
        ]
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    result["duration_ms"] = elapsed_ms
    findings: list[dict[str, Any]] = []
    if result.get("expired"):
        findings.append(
            Finding(
                id="TLS-CERT-EXPIRED",
                title="TLS certificate is expired",
                severity="high",
                confidence="high",
                category="ssl",
                target=target.host,
                evidence=f"Certificate notAfter={result.get('not_after')}",
                recommendation="Renew and deploy a valid TLS certificate.",
            ).to_dict()
        )
    logger.info("TLS inspection complete: grade %s in %sms", result.get("grade"), elapsed_ms)
    return [Observation("tls_inspection", result, "python-tls"), Observation("ssl_grade", result.get("grade"), "python-tls")], findings


def _scan_one_port(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            conn.settimeout(5.0)
            banner = _grab_banner(conn, port)
            return {
                "port": port,
                "state": "open",
                "service": _identify_service(port, banner),
                "banner": banner[:200],
            }
    except (OSError, TimeoutError):
        return None


def _grab_banner(conn: socket.socket, port: int) -> str:
    probes = {
        80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
        8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
        25: b"",
        21: b"",
        22: b"",
    }
    probe = probes.get(port)
    try:
        if probe:
            conn.sendall(probe)
        data = conn.recv(1024)
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _identify_service(port: int, banner: str) -> str:
    names = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 443: "https", 445: "smb", 3306: "mysql",
        3389: "rdp", 5432: "postgresql", 6379: "redis", 8080: "http-alt",
        8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
    }
    lowered = banner.lower()
    if "ssh" in lowered:
        return "ssh"
    if "http" in lowered:
        return "http"
    return names.get(port, "unknown")


def _parse_ports(spec: str) -> list[int]:
    if spec in ("all", "full", "all-ports", "1-65535"):
        return list(range(1, 65536))
    if spec == "top1000":
        extended = set(TOP_PORTS)
        extended.update(range(1, 1025))
        return sorted(extended)
    if spec == "top100":
        return sorted(set(TOP_PORTS[:100]))
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start = max(1, int(start_s))
            end = min(65535, int(end_s))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(port for port in ports if 1 <= port <= 65535)


def format_x509_name(rdns: Any) -> str:
    """Format an X.509 RDN tuple/list or string into a clean, human-readable name."""
    if not rdns:
        return ""
    if isinstance(rdns, str):
        s = rdns.strip()
        if s.startswith("(") and ("commonName" in s or "organizationName" in s):
            try:
                return format_x509_name(ast.literal_eval(s))
            except Exception:
                pass
        return s
    parts: dict[str, str] = {}
    if isinstance(rdns, (list, tuple)):
        for item in rdns:
            if isinstance(item, (list, tuple)):
                if len(item) == 2 and isinstance(item[0], str) and isinstance(item[1], str):
                    parts[item[0]] = item[1]
                else:
                    for sub in item:
                        if isinstance(sub, (list, tuple)) and len(sub) == 2 and isinstance(sub[0], str):
                            parts[sub[0]] = str(sub[1])
    elif isinstance(rdns, dict):
        parts = {str(k): str(v) for k, v in rdns.items()}

    cn = parts.get("commonName") or parts.get("CN")
    org = parts.get("organizationName") or parts.get("O")
    country = parts.get("countryName") or parts.get("C")

    components: list[str] = []
    if org:
        if cn and cn != org:
            components.append(f"{org} ({cn})")
        else:
            components.append(org)
    elif cn:
        components.append(cn)

    if country:
        components.append(country)

    if components:
        return ", ".join(components)
    if cn:
        return cn
    return str(rdns) if not isinstance(rdns, (list, tuple, dict)) else ""


def extract_common_name(rdns: Any) -> str:
    """Extract commonName or subject string from X.509 RDN structure."""
    if not rdns:
        return ""
    if isinstance(rdns, str):
        s = rdns.strip()
        if s.startswith("(") and "commonName" in s:
            try:
                return extract_common_name(ast.literal_eval(s))
            except Exception:
                pass
        return s
    if isinstance(rdns, dict):
        return str(rdns.get("commonName") or rdns.get("CN") or "")
    if isinstance(rdns, (list, tuple)):
        for item in rdns:
            if isinstance(item, (list, tuple)):
                if len(item) == 2 and item[0] in ("commonName", "CN"):
                    return str(item[1])
                for sub in item:
                    if isinstance(sub, (list, tuple)) and len(sub) == 2 and sub[0] in ("commonName", "CN"):
                        return str(sub[1])
    return ""


def extract_sans(raw_sans: Any) -> list[str]:
    """Extract domain strings from SAN tuples/lists."""
    if not raw_sans:
        return []
    if isinstance(raw_sans, str):
        s = raw_sans.strip()
        if (s.startswith("[") or s.startswith("(")) and ("DNS" in s or "," in s):
            try:
                return extract_sans(ast.literal_eval(s))
            except Exception:
                pass
        return [p.strip() for p in s.split(",") if p.strip()]
    sans: list[str] = []
    if isinstance(raw_sans, (list, tuple)):
        for item in raw_sans:
            if isinstance(item, str):
                sans.append(item)
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                sans.append(str(item[1]))
            elif isinstance(item, dict):
                v = item.get("value") or item.get("name") or item.get("dns")
                if v:
                    sans.append(str(v))
    return sans


def calculate_cert_expiry_days(date_val: Any) -> int:
    """Calculate remaining validity days from certificate expiry date."""
    if not date_val:
        return 0
    if isinstance(date_val, (int, float)):
        return max(0, int((date_val - time.time()) / 86400))
    if isinstance(date_val, str):
        s = date_val.strip()
        try:
            sec = ssl.cert_time_to_seconds(s)
            return max(0, int((sec - time.time()) / 86400))
        except Exception:
            pass
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0, (dt - datetime.now(timezone.utc)).days)
        except Exception:
            pass
        try:
            dt = parsedate_to_datetime(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0, (dt - datetime.now(timezone.utc)).days)
        except Exception:
            pass
    return 0


def _inspect_tls_blocking(host: str, port: int, timeout: float) -> dict[str, Any]:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            cipher = tls.cipher()
            protocol = tls.version()
    not_after = cert.get("notAfter", "")
    not_before = cert.get("notBefore", "")
    expired = False
    expiry_days = calculate_cert_expiry_days(not_after)
    if not_after and isinstance(not_after, str):
        try:
            parsed = ssl.cert_time_to_seconds(not_after)
            expired = parsed < time.time()
        except Exception:
            pass
    grade = _tls_grade(protocol, cipher[0] if cipher else "", expired)

    raw_issuer = cert.get("issuer", [])
    raw_subject = cert.get("subject", [])
    raw_sans = cert.get("subjectAltName", [])

    formatted_issuer = format_x509_name(raw_issuer)
    formatted_subject = extract_common_name(raw_subject) or format_x509_name(raw_subject)
    extracted_sans = extract_sans(raw_sans)

    return {
        "host": host,
        "port": port,
        "protocol": protocol,
        "cipher": cipher[0] if cipher else "",
        "cipher_bits": cipher[2] if cipher else None,
        "subject": formatted_subject,
        "common_name": formatted_subject,
        "cert_subject": formatted_subject,
        "raw_subject": raw_subject,
        "issuer": formatted_issuer,
        "cert_issuer": formatted_issuer,
        "raw_issuer": raw_issuer,
        "not_before": not_before,
        "not_after": not_after,
        "valid_until": not_after,
        "san": extracted_sans,
        "sans": extracted_sans,
        "cert_sans": extracted_sans,
        "raw_san": raw_sans,
        "expired": expired,
        "days_remaining": expiry_days,
        "expiry_days": expiry_days,
        "grade": grade,
    }


def _tls_grade(protocol: str | None, cipher: str, expired: bool) -> str:
    if expired:
        return "F"
    proto = protocol or ""
    lowered = cipher.lower()
    if "ssl" in proto or "rc4" in lowered or "des" in lowered:
        return "F"
    if proto in {"TLSv1", "TLSv1.1"}:
        return "C"
    if proto == "TLSv1.3":
        return "A"
    if proto == "TLSv1.2":
        return "B"
    return "D"
