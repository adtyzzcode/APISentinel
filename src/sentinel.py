import json
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

import requests
from pydantic import BaseModel, ValidationError
from rich.console import Console
from rich.table import Table


class EndpointConfig(BaseModel):
    name: str
    url: str
    expected_status: int = 200
    max_latency_ms: int = 3000
    contract_type: str = "html_page"


class SentinelManifest(BaseModel):
    timeout_sec: int = 10
    ssl_min_days_valid: int = 14
    endpoints: List[EndpointConfig]


class BMKGInfogempaPayload(BaseModel):
    Infogempa: dict


class ProbeResult(BaseModel):
    name: str
    url: str
    status_code: int
    latency_ms: float
    ssl_days_remaining: Optional[int]
    contract_passed: bool
    healthy: bool
    notes: str


def check_ssl_expiry_days(url: str, timeout: int = 5) -> Optional[int]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
            cert = ssock.getpeercert()
            not_after = cert.get("notAfter")
            if not not_after:
                return None
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            return (exp_dt - datetime.now(timezone.utc)).days


def validate_contract(contract_type: str, response: requests.Response) -> tuple[bool, str]:
    if contract_type == "bmkg_quake_feed":
        try:
            data = response.json()
            BMKGInfogempaPayload.model_validate(data)
            gempa_list = data.get("Infogempa", {}).get("gempa", [])
            if not isinstance(gempa_list, list) or len(gempa_list) == 0:
                return False, "Empty gempa array in BMKG payload"
            return True, f"Valid JSON contract ({len(gempa_list)} records)"
        except (ValueError, ValidationError) as exc:
            return False, f"Contract violation: {exc}"
    elif contract_type == "html_page":
        if len(response.text.strip()) > 0 and "<html" in response.text.lower():
            return True, "Valid HTML document"
        return False, "Empty or invalid HTML body"
    return True, "No strict schema rule"


def probe_endpoint(ep: EndpointConfig, timeout_sec: int, ssl_min_days: int) -> ProbeResult:
    start = time.perf_counter()
    try:
        resp = requests.get(ep.url, timeout=timeout_sec, headers={"User-Agent": "APISentinel/1.0"})
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        ssl_days = check_ssl_expiry_days(ep.url, timeout=timeout_sec)
        contract_ok, note = validate_contract(ep.contract_type, resp)
        status_ok = resp.status_code == ep.expected_status
        latency_ok = latency_ms <= ep.max_latency_ms
        ssl_ok = True if ssl_days is None else (ssl_days >= ssl_min_days)
        healthy = status_ok and latency_ok and ssl_ok and contract_ok
        if not status_ok:
            note = f"Expected HTTP {ep.expected_status}, got {resp.status_code}"
        elif not latency_ok:
            note = f"High latency ({latency_ms} ms > {ep.max_latency_ms} ms)"
        elif not ssl_ok:
            note = f"SSL expires soon ({ssl_days} days left)"
        return ProbeResult(
            name=ep.name, url=ep.url, status_code=resp.status_code, latency_ms=latency_ms,
            ssl_days_remaining=ssl_days, contract_passed=contract_ok, healthy=healthy, notes=note,
        )
    except Exception as exc:
        return ProbeResult(
            name=ep.name, url=ep.url, status_code=0,
            latency_ms=round((time.perf_counter() - start) * 1000, 2),
            ssl_days_remaining=None, contract_passed=False, healthy=False, notes=f"Request error: {exc}",
        )


def run_audit(config_path: str, json_output: bool = False) -> int:
    raw = json.loads(Path(config_path).read_text(encoding="utf-8-sig"))
    manifest = SentinelManifest.model_validate(raw)
    results = [probe_endpoint(ep, manifest.timeout_sec, manifest.ssl_min_days_valid) for ep in manifest.endpoints]
    if json_output:
        print(json.dumps([r.model_dump() for r in results], indent=2))
    else:
        console = Console()
        table = Table(title="APISentinel - Synthetic Health, SSL & Contract Report")
        for col in ["Target", "HTTP", "Latency (ms)", "SSL Days", "Contract", "Status", "Notes"]:
            table.add_column(col)
        for r in results:
            ssl_str = f"{r.ssl_days_remaining}d" if r.ssl_days_remaining is not None else "N/A"
            c_str = "[green]PASS[/green]" if r.contract_passed else "[red]FAIL[/red]"
            s_str = "[bold green]HEALTHY[/bold green]" if r.healthy else "[bold red]ALERT[/bold red]"
            table.add_row(r.name, str(r.status_code), str(r.latency_ms), ssl_str, c_str, s_str, r.notes)
        console.print(table)
    return 0 if all(r.healthy for r in results) else 1


if __name__ == "__main__":
    cfg = sys.argv[1] if len(sys.argv) > 1 else "configs/endpoints.json"
    sys.exit(run_audit(cfg, json_output=("--json" in sys.argv)))

