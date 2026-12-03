"""Offline Zeek and Suricata analysis of a scan's proxy traffic."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path

from .storage import now


ROOT = Path(__file__).resolve().parent.parent
ZEEK_LOGS = ("conn", "http", "ssl", "dns", "notice", "weird", "files")
MAX_EVENTS_PER_LOG = 250
MAX_ALERTS = 500


def _json_lines(path: Path, limit: int) -> tuple[int, list[dict]]:
    count = 0
    items: list[dict] = []
    if not path.is_file():
        return count, items
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            count += 1
            if len(items) < limit:
                items.append(item)
    return count, items


def _run(command: list[str], cwd: Path, timeout: int = 120) -> dict:
    try:
        result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                                errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "error": str(exc)[:1000]}
    if result.returncode:
        return {"status": "error", "error": (result.stderr or result.stdout)[-1000:],
                "exit_code": result.returncode}
    return {"status": "completed"}


def analyze_traffic(capture: dict) -> dict:
    """Analyze one scan, retaining original engine logs beside the PCAP."""
    pcap = Path(capture["path"])
    root = pcap.parent
    zeek_dir = root / "zeek"
    suricata_dir = root / "suricata"
    zeek_dir.mkdir(exist_ok=True)
    suricata_dir.mkdir(exist_ok=True)
    result = {"version": 1, "analyzed_at": now(), "capture": capture,
              "zeek": {"status": "unavailable", "counts": {}, "logs": {}},
              "suricata": {"status": "unavailable", "event_counts": {},
                            "alert_count": 0, "alerts": []}}
    if not capture.get("flows"):
        result["status"] = "no_traffic"
        return result

    zeek = shutil.which("zeek") or "/opt/zeek/bin/zeek"
    if Path(zeek).is_file():
        command = [zeek, "-C", "-r", str(pcap), "LogAscii::use_json=T",
                   str(ROOT / "rules" / "wendy.zeek")]
        custom = Path(os.environ.get("ZEEK_LOCAL_SCRIPT", "/app/local-rules/local.zeek"))
        if custom.is_file() and custom.stat().st_size <= 1_000_000:
            command.append(str(custom))
        result["zeek"].update(_run(command, zeek_dir))
        for name in ZEEK_LOGS:
            count, items = _json_lines(zeek_dir / f"{name}.log", MAX_EVENTS_PER_LOG)
            if count:
                result["zeek"]["counts"][name] = count
                result["zeek"]["logs"][name] = items
    else:
        result["zeek"]["error"] = "Zeek binary is unavailable"

    suricata = shutil.which("suricata")
    if suricata:
        rules = [ROOT / "rules" / "wendy.rules"]
        custom = Path(os.environ.get("SURICATA_LOCAL_RULES", "/app/local-rules/local.rules"))
        if custom.is_file() and custom.stat().st_size <= 2_000_000:
            rules.append(custom)
        rule_path = suricata_dir / "active.rules"
        rule_path.write_text("\n".join(path.read_text() for path in rules) + "\n")
        command = [suricata, "-c", "/etc/suricata/suricata.yaml", "-r", str(pcap),
                   "-l", str(suricata_dir), "-S", str(rule_path), "--runmode", "single",
                   "--set", "detect.sgh-mpm-caching=no"]
        result["suricata"].update(_run(command, suricata_dir))
        counts: Counter[str] = Counter()
        alerts = []
        eve = suricata_dir / "eve.json"
        if eve.is_file():
            with eve.open(encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    event_type = item.get("event_type", "unknown")
                    counts[event_type] += 1
                    if event_type == "alert" and len(alerts) < MAX_ALERTS:
                        alert = item.get("alert") or {}
                        alerts.append({"timestamp": item.get("timestamp"), "src_ip": item.get("src_ip"),
                                       "src_port": item.get("src_port"), "dest_ip": item.get("dest_ip"),
                                       "dest_port": item.get("dest_port"), "proto": item.get("proto"),
                                       "app_proto": item.get("app_proto"),
                                       "signature_id": alert.get("signature_id"),
                                       "signature": alert.get("signature"), "category": alert.get("category"),
                                       "severity": alert.get("severity"), "action": alert.get("action")})
        result["suricata"].update(event_counts=dict(counts), alert_count=counts["alert"], alerts=alerts,
                                  rules=[path.name for path in rules])
    else:
        result["suricata"]["error"] = "Suricata binary is unavailable"
    statuses = {result["zeek"]["status"], result["suricata"]["status"]}
    result["status"] = "completed" if statuses == {"completed"} else "partial" if "completed" in statuses else "unavailable"
    return result
