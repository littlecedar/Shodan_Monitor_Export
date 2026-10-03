#!/usr/bin/env python3
"""
Export Shodan Monitor (network alert) hosts to CSV.

Lists monitored alerts, looks up each IP with the Host API, and writes one
CSV row per open service.

Usage:
  export SHODAN_API_KEY='your-key'
  python3 shodan_import.py
  python3 shodan_import.py --output-dir .
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import shodan

try:
    import requests
except ImportError:  # shodan always depends on requests; keep the import local
    requests = None


MAX_HOSTS_PER_NETWORK = 256
DEFAULT_RETRIES = 3

CSV_FIELDS = [
    "alert_name",
    "alert_id",
    "ip",
    "port",
    "transport",
    "product",
    "version",
    "org",
    "isp",
    "asn",
    "hostnames",
    "domains",
    "country",
    "city",
    "os",
    "module",
    "timestamp",
    "banner",
]


def normalize_api_key(raw: str | None) -> str:
    key = (raw or "").strip().strip("\r")
    if len(key) >= 2 and key[0] == key[-1] and key[0] in {"'", '"'}:
        key = key[1:-1].strip()
    return key


def get_api_key(cli_key: str | None) -> str:
    key = normalize_api_key(
        cli_key or os.environ.get("SHODAN_API_KEY") or os.environ.get("SHODAN_KEY")
    )
    if not key or key == "ENTER_API_KEY":
        print("Error: set SHODAN_API_KEY (or pass --api-key).", file=sys.stderr)
        sys.exit(1)
    return key


def csv_safe(value: object) -> str:
    text = "" if value is None else str(value)
    # Keep spreadsheet apps from treating banners as formulas.
    if text[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text


def join_list(values: object) -> str:
    if isinstance(values, str):
        return values
    if not isinstance(values, (list, tuple)):
        return ""
    return ";".join(str(item) for item in values if item)


def truncate_banner(banner: str) -> str:
    banner = banner.replace("\x00", "")
    if len(banner) > 500:
        banner = banner[:500] + "..."
    return banner.replace("\r", " ").replace("\n", "\\n")


def is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return True
    if requests is not None and isinstance(exc, requests.RequestException):
        return True
    if isinstance(exc, shodan.APIError):
        message = str(exc).lower()
        if "invalid api key" in message or "no information available" in message:
            return False
        return any(
            token in message
            for token in (
                "rate limit",
                "timeout",
                "timed out",
                "try again",
                "unable to connect",
                "429",
                "502",
                "503",
                "504",
            )
        )
    return False


def call_with_retries(action, retries: int, delay: float):
    retryable_types: tuple[type[BaseException], ...] = (
        shodan.APIError,
        TimeoutError,
        ConnectionError,
        OSError,
    )
    if requests is not None:
        retryable_types = retryable_types + (requests.RequestException,)

    attempt = 0
    while True:
        try:
            return action()
        except retryable_types as exc:
            attempt += 1
            if attempt > retries or not is_retryable(exc):
                raise
            wait = max(delay, 1.0) * attempt
            print(f"  retry {attempt}/{retries} in {wait:.0f}s: {exc}", file=sys.stderr)
            time.sleep(wait)


def expand_monitored_targets(raw_targets: list[str]) -> list[str]:
    """Turn alert filter IPs/CIDRs into individual host addresses."""
    hosts: list[str] = []
    seen: set[str] = set()

    for target in raw_targets:
        target = str(target or "").strip()
        if not target:
            continue
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            print(f"  skipping invalid target: {target}", file=sys.stderr)
            continue

        if network.num_addresses > MAX_HOSTS_PER_NETWORK:
            print(
                f"  skipping {target}: {network.num_addresses} hosts "
                f"(max {MAX_HOSTS_PER_NETWORK})",
                file=sys.stderr,
            )
            continue

        # /32 and /128: hosts() is empty, so walk the network itself.
        addresses = network.hosts() if network.num_addresses > 2 else network
        for ip in addresses:
            ip_str = str(ip)
            if ip_str not in seen:
                seen.add(ip_str)
                hosts.append(ip_str)

        if network.num_addresses <= 2:
            ip_str = str(network.network_address)
            if ip_str not in seen:
                seen.add(ip_str)
                hosts.append(ip_str)

    return hosts


def as_alert_list(payload: object) -> list:
    if not payload:
        return []
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("matches", "data", "alerts"):
            nested = payload.get(key)
            if isinstance(nested, list):
                return nested
        if "id" in payload or "filters" in payload:
            return [payload]
    raise shodan.APIError(f"Unexpected alerts response type: {type(payload).__name__}")


def monitored_targets(api: shodan.Shodan, retries: int, delay: float) -> list[tuple[str, str, str]]:
    """Return (ip, alert_name, alert_id) for active network alerts."""
    payload = call_with_retries(
        lambda: api.alerts(include_expired=False),
        retries,
        delay,
    )
    alerts = as_alert_list(payload)

    targets: list[tuple[str, str, str]] = []
    seen_ips: set[str] = set()

    print(f"Found {len(alerts)} active monitor alert(s)")
    for alert in alerts:
        if not isinstance(alert, dict):
            print(f"  skipping malformed alert: {alert!r}", file=sys.stderr)
            continue
        name = str(alert.get("name") or "")
        alert_id = str(alert.get("id") or "")
        filters = alert.get("filters") or {}
        if not isinstance(filters, dict):
            filters = {}
        raw_ips = filters.get("ip") or []
        if isinstance(raw_ips, str):
            raw_ips = [raw_ips]
        elif not isinstance(raw_ips, list):
            raw_ips = []

        print(f"  alert '{name}' ({alert_id}): {len(raw_ips)} target(s)")
        for ip in expand_monitored_targets([str(item) for item in raw_ips]):
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            targets.append((ip, name, alert_id))

    return targets


def flatten_host_service(
    host: dict,
    service: dict,
    alert_name: str,
    alert_id: str,
) -> dict:
    location = host.get("location") or service.get("location") or {}
    if not isinstance(location, dict):
        location = {}
    banner = service.get("data") or ""
    if not isinstance(banner, str):
        banner = str(banner)

    row = {
        "alert_name": alert_name,
        "alert_id": alert_id,
        "ip": host.get("ip_str") or service.get("ip_str") or "",
        "port": service.get("port", ""),
        "transport": service.get("transport", ""),
        "product": service.get("product", ""),
        "version": service.get("version", ""),
        "org": host.get("org") or service.get("org") or "",
        "isp": host.get("isp") or service.get("isp") or "",
        "asn": host.get("asn") or service.get("asn") or "",
        "hostnames": join_list(host.get("hostnames") or service.get("hostnames")),
        "domains": join_list(host.get("domains") or service.get("domains")),
        "country": location.get("country_name", ""),
        "city": location.get("city", ""),
        "os": host.get("os") or service.get("os") or "",
        "module": (service.get("_shodan") or {}).get("module", "")
        if isinstance(service.get("_shodan"), dict)
        else "",
        "timestamp": service.get("timestamp", ""),
        "banner": truncate_banner(banner),
    }
    return {key: csv_safe(value) for key, value in row.items()}


def fetch_monitored_results(
    api: shodan.Shodan,
    delay: float,
    retries: int,
) -> tuple[int, int, list[dict]]:
    """Return (host_count, skipped_count, rows)."""
    targets = monitored_targets(api, retries, delay)
    if not targets:
        print("No monitored IPs found on this account.", file=sys.stderr)
        return 0, 0, []

    print(f"Looking up {len(targets)} monitored host(s)...")
    rows: list[dict] = []
    skipped = 0

    for index, (ip, alert_name, alert_id) in enumerate(targets, start=1):
        print(f"[{index}/{len(targets)}] {ip} ({alert_name or 'unnamed'})")
        try:
            host = call_with_retries(lambda ip=ip: api.host(ip), retries, delay)
        except shodan.APIError as exc:
            skipped += 1
            print(f"  skip: {exc}")
            continue
        except (TimeoutError, ConnectionError, OSError) as exc:
            skipped += 1
            print(f"  skip: {exc}")
            continue
        except Exception as exc:
            if requests is None or not isinstance(exc, requests.RequestException):
                raise
            skipped += 1
            print(f"  skip: {exc}")
            continue

        if not isinstance(host, dict):
            skipped += 1
            print("  skip: unexpected host response")
            continue

        services = host.get("data") or []
        if not isinstance(services, list) or not services:
            rows.append(
                flatten_host_service(
                    host,
                    {"port": "", "data": ""},
                    alert_name,
                    alert_id,
                )
            )
            print("  no open services in Shodan data")
        else:
            written = 0
            for service in services:
                if not isinstance(service, dict):
                    continue
                rows.append(flatten_host_service(host, service, alert_name, alert_id))
                written += 1
            print(f"  {written} service(s)")

        if delay > 0 and index < len(targets):
            time.sleep(delay)

    return len(targets), skipped, rows


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export Shodan Monitor hosts (network alerts) to CSV.",
    )
    parser.add_argument(
        "--api-key",
        help="Shodan API key (default: SHODAN_API_KEY env var)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent),
        help="Directory to save CSV files (default: this script's directory)",
    )
    parser.add_argument(
        "--filename",
        help="CSV filename (default: shodan_monitor_<timestamp>.csv)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Seconds to wait between host lookups (default: 1.0)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        help=f"Retries for rate limits and connection errors (default: {DEFAULT_RETRIES})",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.retries < 0:
        print("Error: --retries must be 0 or greater.", file=sys.stderr)
        sys.exit(1)

    api = shodan.Shodan(get_api_key(args.api_key))
    output_dir = Path(args.output_dir).expanduser().resolve()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = args.filename or f"shodan_monitor_{stamp}.csv"
    output_path = output_dir / filename

    try:
        host_count, skipped, rows = fetch_monitored_results(api, args.delay, args.retries)
    except shodan.APIError as exc:
        print(f"Shodan API error: {exc}", file=sys.stderr)
        sys.exit(1)
    except (TimeoutError, ConnectionError, OSError) as exc:
        print(f"Network error: {exc}", file=sys.stderr)
        sys.exit(1)

    if host_count == 0:
        sys.exit(2)

    try:
        write_csv(output_path, rows)
    except OSError as exc:
        print(f"Could not write {output_path}: {exc}", file=sys.stderr)
        sys.exit(1)

    print(
        f"Wrote {len(rows)} service row(s) from {host_count} monitored host(s) "
        f"({skipped} skipped) to {output_path}"
    )
    if skipped == host_count:
        sys.exit(3)


if __name__ == "__main__":
    main()
