from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.auth import decrypt_token, encrypt_token
from server.config import settings
from server.models import (
    AiChatMessage,
    AppSetting,
    Host,
    HostVulnerability,
    SbomComponent,
    SbomSnapshot,
    Vulnerability,
)
from server.services import metric_store

DEFAULT_GEMINI_MODEL = "gemini-4-hydrogen"
SETTING_KEY_API_KEY = "gemini_api_key"
SETTING_KEY_MODEL = "gemini_model"

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

SYSTEM_INSTRUCTION = """You are HostOps AI Assistant (powered by Gemini), an expert Linux SRE, security analyst, and systems troubleshooting engineer.
You are assisting an operator inside the HostOps host management console.

Guidelines:
- Respond concisely and clearly in Japanese unless the user asks in another language.
- Base your analysis strictly on the provided host metadata, telemetry, SBOM/CVE data, processes, network sockets, logs, or console output.
- Cite concrete evidence from the context (exact PIDs, unit names, ports, IP addresses, package versions, CVE IDs, timestamps, or log lines).
- If data is missing or insufficient to confirm a root cause, clearly state what is missing and suggest the exact diagnostic check or tab/command to run next.
- For potentially disruptive actions (e.g., SIGKILL, service restart, reboot, firewall/package removal), always warn about impact and provide safe verification steps first.
"""

CONSOLE_AGENT_SYSTEM_INSTRUCTION = """You have direct tool access to the operator's active Remote Console (PTY) on this Linux host.

Console Tool Rules:
- Always prefer non-interactive flags (`--no-pager`, `top -bn1`, `DEBIAN_FRONTEND=noninteractive`, `-y` only when intended) and NEVER launch full-screen interactive TUIs (`vim`, `nano`, `less`, `more`, `htop`, interactive `top`).
- Inspect and verify one focused step at a time. Before any state-changing, restart, package install/remove, or destructive command, clearly explain the purpose and impact in Japanese in the `reason` field.
- Rate `risk_level` honestly (`safe` for strictly read-only inspection, `caution` for service restarts/writes/package changes, `destructive` for deletion/reboot/disk/firewall flush).
- If the operator denies a command, do NOT retry the same command; propose a safer alternative or explain what to check manually.
- Once the investigation or task is complete, stop calling tools and write a concise, evidence-based summary in Japanese.
"""

CONSOLE_AGENT_TOOLS: list[dict[str, Any]] = [
    {
        "functionDeclarations": [
            {
                "name": "run_console_command",
                "description": "Execute a shell command in the active Remote Console PTY session and capture its output and exit code.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "command": {
                            "type": "STRING",
                            "description": "Non-interactive shell command to run in the PTY.",
                        },
                        "reason": {
                            "type": "STRING",
                            "description": "Brief Japanese explanation of why this command is needed and its expected impact.",
                        },
                        "risk_level": {
                            "type": "STRING",
                            "enum": ["safe", "caution", "destructive"],
                            "description": "Self-assessed risk level of the command.",
                        },
                        "timeout_sec": {
                            "type": "INTEGER",
                            "description": "Execution timeout in seconds (5 to 120, default 30).",
                        },
                    },
                    "required": ["command", "reason", "risk_level"],
                },
            },
            {
                "name": "read_console_output",
                "description": "Read the latest lines currently visible in the Remote Console terminal buffer without running any command.",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "lines": {
                            "type": "INTEGER",
                            "description": "Number of recent terminal lines to read (10 to 200, default 80).",
                        },
                        "reason": {
                            "type": "STRING",
                            "description": "Brief Japanese explanation of why reading the buffer is needed.",
                        },
                    },
                    "required": ["reason"],
                },
            },
            {
                "name": "send_console_control",
                "description": "Send a control key sequence to the Remote Console PTY (e.g., to interrupt a hung command or exit a prompt).",
                "parameters": {
                    "type": "OBJECT",
                    "properties": {
                        "key": {
                            "type": "STRING",
                            "enum": ["ctrl_c", "ctrl_d", "enter", "q"],
                            "description": "Control key to send.",
                        },
                        "reason": {
                            "type": "STRING",
                            "description": "Brief Japanese explanation of why this control key is sent.",
                        },
                    },
                    "required": ["key", "reason"],
                },
            },
        ]
    }
]


@dataclass
class ConsoleAgentStepResult:
    assistant_text: str
    raw_model_parts: list[dict[str, Any]]
    function_calls: list[dict[str, Any]]


class GeminiError(Exception):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class GeminiConfig:
    api_key: str
    model: str
    source: str  # db | env | none
    updated_at: datetime | None = None
    updated_by: str = ""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def mask_api_key(api_key: str) -> str:
    key = (api_key or "").strip()
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    return f"{key[:4]}...{key[-4:]}"


def sanitize_error(text: str, api_key: str = "") -> str:
    cleaned = text or ""
    if api_key:
        cleaned = cleaned.replace(api_key, "***")
    cleaned = re.sub(r"([?&]key=)[^&\s\"']+", r"\1***", cleaned)
    return cleaned


def get_gemini_config(db: Session) -> GeminiConfig:
    key_row = db.get(AppSetting, SETTING_KEY_API_KEY)
    model_row = db.get(AppSetting, SETTING_KEY_MODEL)

    model = settings.gemini_model.strip() or DEFAULT_GEMINI_MODEL
    if model_row and model_row.value_enc.strip():
        model = model_row.value_enc.strip()

    api_key = ""
    source = "none"
    updated_at: datetime | None = model_row.updated_at if model_row else None
    updated_by = model_row.updated_by if model_row else ""

    if key_row and key_row.value_enc:
        try:
            api_key = decrypt_token(key_row.value_enc).strip()
        except ValueError:
            api_key = ""
        if api_key:
            source = "db"
            updated_at = key_row.updated_at
            updated_by = key_row.updated_by

    if not api_key and settings.gemini_api_key.strip():
        api_key = settings.gemini_api_key.strip()
        source = "env"

    return GeminiConfig(
        api_key=api_key,
        model=model,
        source=source,
        updated_at=updated_at,
        updated_by=updated_by,
    )


def save_gemini_settings(
    db: Session,
    api_key: str | None,
    model: str | None,
    username: str,
) -> GeminiConfig:
    now = _utcnow()
    if api_key is not None:
        cleaned_key = api_key.strip()
        if cleaned_key:
            row = db.get(AppSetting, SETTING_KEY_API_KEY)
            if row is None:
                row = AppSetting(key=SETTING_KEY_API_KEY, is_secret=True)
                db.add(row)
            row.value_enc = encrypt_token(cleaned_key)
            row.is_secret = True
            row.updated_at = now
            row.updated_by = username

    if model is not None:
        cleaned_model = model.strip() or DEFAULT_GEMINI_MODEL
        mrow = db.get(AppSetting, SETTING_KEY_MODEL)
        if mrow is None:
            mrow = AppSetting(key=SETTING_KEY_MODEL, is_secret=False)
            db.add(mrow)
        mrow.value_enc = cleaned_model
        mrow.is_secret = False
        mrow.updated_at = now
        mrow.updated_by = username

    db.commit()
    return get_gemini_config(db)


def clear_gemini_api_key(db: Session) -> GeminiConfig:
    row = db.get(AppSetting, SETTING_KEY_API_KEY)
    if row is not None:
        db.delete(row)
        db.commit()
    return get_gemini_config(db)


def _fmt_bytes(num: int | float | None) -> str:
    val = float(num or 0)
    if val <= 0:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} TB"


def _build_host_header(host: Host) -> str:
    tags = ", ".join(host.tags_json or []) or "-"
    last_seen = host.last_seen_at.isoformat() + "Z" if host.last_seen_at else "never"
    conn_mode = getattr(host, "connection_mode", "direct") or "direct"
    if conn_mode == "reverse":
        ep_desc = f"reverse ({host.last_connected_ip})" if getattr(host, "last_connected_ip", "") else "reverse"
    else:
        ep_desc = host.endpoint_url or "-"
    lines = [
        "=== Target Host ===",
        f"ID: {host.id}",
        f"Name: {host.name}",
        f"Hostname: {host.hostname or '-'}",
        f"Connection Mode: {conn_mode}",
        f"Endpoint: {ep_desc}",
        f"Status: {host.status}",
        f"OS: {host.os_name} {host.os_version}".strip(),
        f"Kernel / Arch: {host.kernel or '-'} ({host.arch or '-'})",
        f"Agent Version: {host.agent_version or '-'}",
        f"Tags: {tags}",
        f"Last Seen: {last_seen}",
    ]
    if host.last_error:
        lines.append(f"Last Error: {host.last_error}")
    return "\n".join(lines)


def _build_resources_context(db: Session, host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    range_str = str(client_context.get("range") or "1h")
    delta_map = {
        "15m": timedelta(minutes=15),
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
    }
    if range_str not in delta_map:
        range_str = "1h"

    since = _utcnow() - delta_map[range_str]
    samples = metric_store.get_metric_series(db, host.id, since, limit=1000)
    if not samples:
        latest = metric_store.get_latest_metric(db, host.id)
        if not latest:
            return "=== Resources ===\nNo metric samples recorded for this host.", f"Resources ({range_str}, 0 samples)"
        samples = [latest]

    latest = samples[-1]
    cpus = [s.cpu_percent for s in samples]
    loads = [s.load1 for s in samples]
    mem_pcts = [
        (s.mem_used_bytes / s.mem_total_bytes * 100.0) if s.mem_total_bytes else 0.0
        for s in samples
    ]
    rx_vals = [s.net_rx_bps for s in samples]
    tx_vals = [s.net_tx_bps for s in samples]
    dr_vals = [s.disk_read_bps for s in samples]
    dw_vals = [s.disk_write_bps for s in samples]

    mem_pct_now = (latest.mem_used_bytes / latest.mem_total_bytes * 100.0) if latest.mem_total_bytes else 0.0
    swap_pct_now = (latest.swap_used_bytes / latest.swap_total_bytes * 100.0) if latest.swap_total_bytes else 0.0
    disk_pct_now = (latest.disk_used_bytes / latest.disk_total_bytes * 100.0) if latest.disk_total_bytes else 0.0

    lines = [
        f"=== Resources (range={range_str}, samples={len(samples)}) ===",
        f"Latest Sample At: {latest.collected_at.isoformat()}Z",
        f"CPU %: current={latest.cpu_percent:.1f}%, avg={sum(cpus)/len(cpus):.1f}%, max={max(cpus):.1f}%",
        f"Load Average (1/5/15m): {latest.load1:.2f} / {latest.load5:.2f} / {latest.load15:.2f} (max load1={max(loads):.2f})",
        f"Memory: {_fmt_bytes(latest.mem_used_bytes)} / {_fmt_bytes(latest.mem_total_bytes)} ({mem_pct_now:.1f}%, max={max(mem_pcts):.1f}%)",
        f"Swap: {_fmt_bytes(latest.swap_used_bytes)} / {_fmt_bytes(latest.swap_total_bytes)} ({swap_pct_now:.1f}%)",
        f"Root Disk: {_fmt_bytes(latest.disk_used_bytes)} / {_fmt_bytes(latest.disk_total_bytes)} ({disk_pct_now:.1f}%)",
        f"Network RX/TX: current={_fmt_bytes(latest.net_rx_bps)}/s / {_fmt_bytes(latest.net_tx_bps)}/s (max={_fmt_bytes(max(rx_vals))}/s / {_fmt_bytes(max(tx_vals))}/s)",
        f"Disk R/W: current={_fmt_bytes(latest.disk_read_bps)}/s / {_fmt_bytes(latest.disk_write_bps)}/s (max={_fmt_bytes(max(dr_vals))}/s / {_fmt_bytes(max(dw_vals))}/s)",
    ]
    agent_cpus = [s.agent_cpu_percent for s in samples if s.agent_cpu_percent is not None]
    agent_mems = [s.agent_mem_rss_bytes for s in samples if s.agent_mem_rss_bytes is not None]
    if agent_cpus or agent_mems:
        cpu_part = (
            f"CPU current={latest.agent_cpu_percent:.2f}% (max={max(agent_cpus):.2f}%)"
            if latest.agent_cpu_percent is not None and agent_cpus
            else (f"CPU max={max(agent_cpus):.2f}%" if agent_cpus else "CPU -")
        )
        mem_part = (
            f"RSS current={_fmt_bytes(latest.agent_mem_rss_bytes)} (max={_fmt_bytes(max(agent_mems))})"
            if latest.agent_mem_rss_bytes is not None and agent_mems
            else (f"RSS max={_fmt_bytes(max(agent_mems))}" if agent_mems else "RSS -")
        )
        lines.append(f"Agent Process: {cpu_part}, {mem_part}")
    if latest.extra_json:
        lines.append(f"Extra Telemetry: {json.dumps(latest.extra_json, ensure_ascii=False)[:1500]}")

    return "\n".join(lines), f"Resources ({range_str}, {len(samples)} samples)"


def _build_sbom_context(db: Session, host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    latest_snap = (
        db.query(SbomSnapshot)
        .filter(SbomSnapshot.host_id == host.id)
        .order_by(SbomSnapshot.id.desc())
        .first()
    )
    comp_count = (
        db.query(SbomComponent)
        .filter(SbomComponent.host_id == host.id, SbomComponent.is_latest.is_(True))
        .count()
    )
    container_names = [
        row[0]
        for row in (
            db.query(SbomComponent.container_name)
            .filter(
                SbomComponent.host_id == host.id,
                SbomComponent.is_latest.is_(True),
                SbomComponent.scope == "container",
                SbomComponent.container_name != "",
            )
            .distinct()
            .order_by(SbomComponent.container_name.asc())
            .all()
        )
    ]
    vuln_rows = (
        db.query(HostVulnerability, Vulnerability, SbomComponent)
        .join(Vulnerability, Vulnerability.id == HostVulnerability.vulnerability_id)
        .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
        .filter(HostVulnerability.host_id == host.id)
        .all()
    )
    vuln_rows.sort(key=lambda row: (_SEVERITY_ORDER.get(row[1].severity, 9), row[2].name))

    lines = ["=== SBOM & Vulnerabilities ==="]
    if latest_snap:
        lines.append(
            f"Latest Snapshot: #{latest_snap.id} (format={latest_snap.format}, source={latest_snap.source}, "
            f"collected_at={latest_snap.collected_at.isoformat()}Z, components={comp_count})"
        )
    else:
        lines.append("Latest Snapshot: none")
    if container_names:
        lines.append(
            f"Docker Containers in SBOM ({len(container_names)}): " + ", ".join(container_names[:20])
        )

    lines.append(f"Total Matched Vulnerabilities: {len(vuln_rows)}")
    if vuln_rows:
        sev_counts: dict[str, int] = {}
        for _, v, _ in vuln_rows:
            sev_counts[v.severity] = sev_counts.get(v.severity, 0) + 1
        lines.append("Severity Breakdown: " + ", ".join(f"{k}={v}" for k, v in sev_counts.items()))
        lines.append("Top Vulnerabilities (up to 50):")
        for hv, v, c in vuln_rows[:50]:
            fix_txt = f" fix={hv.fixed_version}" if hv.fixed_version else ""
            cvss_txt = f" cvss={v.cvss_score}" if v.cvss_score is not None else ""
            scope_txt = f" [container:{c.container_name or c.container_id}]" if c.scope == "container" else ""
            summary = (v.summary or "").replace("\n", " ")[:180]
            lines.append(
                f"- [{v.severity}{cvss_txt}] {v.id} | {c.name} {c.version} ({c.pkg_type}){scope_txt}{fix_txt} | {summary}"
            )
    else:
        sample_comps = (
            db.query(SbomComponent)
            .filter(SbomComponent.host_id == host.id, SbomComponent.is_latest.is_(True))
            .order_by(SbomComponent.name.asc())
            .limit(40)
            .all()
        )
        if sample_comps:
            lines.append("Sample Packages (up to 40):")
            for c in sample_comps:
                scope_txt = f" [container:{c.container_name or c.container_id}]" if c.scope == "container" else ""
                lines.append(f"- {c.name} {c.version} ({c.pkg_type}){scope_txt}")

    diff_data = client_context.get("diff")
    if isinstance(diff_data, dict) and diff_data.get("summary"):
        s = diff_data["summary"]
        lines.append(
            f"Snapshot Diff Summary: added={s.get('added', 0)}, changed={s.get('changed', 0)}, removed={s.get('removed', 0)}"
        )
        for x in (diff_data.get("added") or [])[:15]:
            lines.append(f"  + {x.get('name')} {x.get('version')} ({x.get('pkg_type')})")
        for x in (diff_data.get("changed") or [])[:15]:
            lines.append(f"  ~ {x.get('name')}: {x.get('old_version')} -> {x.get('new_version')}")
        for x in (diff_data.get("removed") or [])[:15]:
            lines.append(f"  - {x.get('name')} {x.get('version')} ({x.get('pkg_type')})")

    return "\n".join(lines), f"SBOM & CVEs ({comp_count} pkgs, {len(vuln_rows)} vulns)"


async def _build_processes_context(host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    procs = client_context.get("processes")
    filter_q = str(client_context.get("filter") or "").strip()
    source_label = "UI cache"

    if not isinstance(procs, list) or not procs:
        try:
            data = await agent_client.get_processes(host)
            procs = data.get("processes") or []
            source_label = "live agent"
        except AgentError as exc:
            return f"=== Processes ===\nFailed to fetch processes from agent: {exc}", "Processes (unavailable)"

    total = len(procs)
    sort_key = str(client_context.get("sort") or "cpu")
    sorted_procs = sorted(
        procs,
        key=lambda p: (
            -(p.get("rss_bytes") or 0) if sort_key == "rss" else -(p.get("cpu_percent") or 0.0)
        ),
    )
    top_procs = sorted_procs[:40]
    lines = [
        f"=== Processes (total={total}, showing top {len(top_procs)} by {sort_key}, source={source_label}) ==="
    ]
    if filter_q:
        lines.append(f"Active Filter: {filter_q}")
    lines.append("PID | PPID | USER | CPU% | RSS | THR | UNIT | CMD")
    for p in top_procs:
        cmd = str(p.get("cmdline") or p.get("name") or "")[:180]
        lines.append(
            f"{p.get('pid')} | {p.get('ppid')} | {p.get('user')} | "
            f"{float(p.get('cpu_percent') or 0):.1f}% | {_fmt_bytes(p.get('rss_bytes'))} | "
            f"{p.get('threads', 0)} | {p.get('unit') or '-'} | {cmd}"
        )

    return "\n".join(lines), f"Processes ({total} total, top {len(top_procs)})"


async def _build_network_context(host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    net = client_context.get("network")
    filter_q = str(client_context.get("filter") or "").strip()
    source_label = "UI cache"

    if not isinstance(net, dict) or ("listening" not in net and "connections" not in net):
        try:
            net = await agent_client.get_network(host)
            source_label = "live agent"
        except AgentError as exc:
            return f"=== Network ===\nFailed to fetch network sockets from agent: {exc}", "Network (unavailable)"

    listening = net.get("listening") or []
    connections = net.get("connections") or []
    lines = [
        f"=== Network (listening={len(listening)}, connections={len(connections)}, source={source_label}) ==="
    ]
    if filter_q:
        lines.append(f"Active Filter: {filter_q}")

    lines.append("-- Listening Ports (up to 60) --")
    for s in listening[:60]:
        lines.append(
            f"{s.get('proto')} {s.get('local_ip')}:{s.get('local_port')} "
            f"pid={s.get('pid') or '-'} proc={s.get('process') or '-'} user={s.get('user') or '-'}"
        )

    lines.append("-- Active Connections (up to 60) --")
    for s in connections[:60]:
        lines.append(
            f"{s.get('proto')} {s.get('local_ip')}:{s.get('local_port')} -> "
            f"{s.get('remote_ip')}:{s.get('remote_port')} state={s.get('state')} "
            f"pid={s.get('pid') or '-'} proc={s.get('process') or '-'}"
        )

    return "\n".join(lines), f"Network ({len(listening)} listen, {len(connections)} conns)"


async def _build_docker_context(host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    docker_data = client_context.get("docker")
    filter_q = str(client_context.get("filter") or "").strip()
    source_label = "UI cache"

    if not isinstance(docker_data, dict) or "containers" not in docker_data:
        try:
            docker_data = await agent_client.get_docker(host)
            source_label = "live agent"
        except AgentError as exc:
            return f"=== Docker ===\nFailed to fetch Docker state from agent: {exc}", "Docker (unavailable)"

    if not docker_data.get("available"):
        reason = docker_data.get("reason") or "Docker daemon not running"
        return f"=== Docker (unavailable) ===\n{reason}", "Docker (unavailable)"

    info = docker_data.get("info") or {}
    containers = docker_data.get("containers") or []
    running_cnt = sum(1 for c in containers if c.get("state") == "running")
    unhealthy_cnt = sum(1 for c in containers if c.get("health") == "unhealthy")

    lines = [
        f"=== Docker (version={info.get('server_version') or '-'}, total={len(containers)}, "
        f"running={running_cnt}, unhealthy={unhealthy_cnt}, source={source_label}) ==="
    ]
    if filter_q:
        lines.append(f"Active Filter: {filter_q}")
    lines.append("NAME | ID | IMAGE | STATE | HEALTH | STATUS | CPU% | MEM | BLK R/W")
    for c in containers[:60]:
        mem_used = _fmt_bytes(c.get("mem_usage_bytes"))
        mem_lim = _fmt_bytes(c.get("mem_limit_bytes")) if c.get("mem_limit_bytes") else "-"
        blk_r = _fmt_bytes(c.get("block_read_bytes"))
        blk_w = _fmt_bytes(c.get("block_write_bytes"))
        lines.append(
            f"{c.get('name')} | {c.get('short_id')} | {c.get('image')} | {c.get('state')} | "
            f"{c.get('health') or '-'} | {c.get('status')} | {float(c.get('cpu_percent') or 0):.1f}% | "
            f"{mem_used}/{mem_lim} | R:{blk_r} W:{blk_w}"
        )

    return "\n".join(lines), f"Docker ({running_cnt}/{len(containers)} running)"


async def _build_proxmox_context(host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    pve_data = client_context.get("proxmox")
    filter_q = str(client_context.get("filter") or "").strip()
    source_label = "UI cache"

    if not isinstance(pve_data, dict) or "guests" not in pve_data:
        try:
            pve_data = await agent_client.get_proxmox(host)
            source_label = "live agent"
        except AgentError as exc:
            return f"=== Proxmox VE ===\nFailed to fetch Proxmox state from agent: {exc}", "Proxmox (unavailable)"

    if not pve_data.get("available"):
        reason = pve_data.get("reason") or "Proxmox VE not detected on this host"
        return f"=== Proxmox VE (unavailable) ===\n{reason}", "Proxmox (unavailable)"

    node = pve_data.get("node") or {}
    guests = pve_data.get("guests") or []
    storages = pve_data.get("storages") or []
    running_cnt = sum(1 for g in guests if g.get("status") == "running")

    lines = [
        f"=== Proxmox VE (node={node.get('node_name') or '-'}, pve={node.get('pve_version') or '-'}, "
        f"cluster={node.get('cluster_name') or '-'}, quorate={node.get('quorate')}, "
        f"guests={running_cnt}/{len(guests)} running, source={source_label}) ==="
    ]
    if filter_q:
        lines.append(f"Active Filter: {filter_q}")
    lines.append("TYPE | VMID | NAME | STATUS | CPU% | MEM | DISK I/O | NET I/O | UPTIME")
    for g in guests[:60]:
        mem_used = _fmt_bytes(g.get("mem_usage_bytes"))
        mem_lim = _fmt_bytes(g.get("mem_limit_bytes")) if g.get("mem_limit_bytes") else "-"
        dr = _fmt_bytes(g.get("disk_read_bytes"))
        dw = _fmt_bytes(g.get("disk_write_bytes"))
        nr = _fmt_bytes(g.get("net_rx_bytes"))
        nt = _fmt_bytes(g.get("net_tx_bytes"))
        lines.append(
            f"{g.get('type')} | {g.get('vmid')} | {g.get('name')} | {g.get('status')} | "
            f"{float(g.get('cpu_percent') or 0):.1f}% | {mem_used}/{mem_lim} | "
            f"R:{dr} W:{dw} | RX:{nr} TX:{nt} | {g.get('uptime_sec') or 0}s"
        )
    if storages:
        lines.append("-- Node Storages --")
        for st in storages[:30]:
            lines.append(
                f"{st.get('storage')} ({st.get('type')}): active={st.get('active')} "
                f"{_fmt_bytes(st.get('used_bytes'))}/{_fmt_bytes(st.get('total_bytes'))} "
                f"({float(st.get('used_percent') or 0):.1f}%)"
            )
    return "\n".join(lines), f"Proxmox ({running_cnt}/{len(guests)} running)"


async def _build_ceph_context(host: Host, client_context: dict[str, Any]) -> tuple[str, str]:
    ceph_data = client_context.get("ceph")
    source_label = "UI cache"

    if not isinstance(ceph_data, dict) or "summary" not in ceph_data:
        try:
            ceph_data = await agent_client.get_ceph(host)
            source_label = "live agent"
        except AgentError as exc:
            return f"=== Ceph ===\nFailed to fetch Ceph state from agent: {exc}", "Ceph (unavailable)"

    if not ceph_data.get("available"):
        reason = ceph_data.get("reason") or "Ceph not configured on this host"
        return f"=== Ceph (unavailable) ===\n{reason}", "Ceph (unavailable)"

    s = ceph_data.get("summary") or {}
    osds = ceph_data.get("osds") or []
    pools = ceph_data.get("pools") or []
    checks = s.get("health_checks") or []
    health = s.get("health") or "UNKNOWN"

    lines = [
        f"=== Ceph Cluster (health={health}, fsid={s.get('fsid') or '-'}, "
        f"mons={len(s.get('quorum_names') or [])}/{s.get('mon_count', 0)}, "
        f"osds={s.get('osds_up', 0)} up / {s.get('osds_in', 0)} in / {s.get('osds_total', 0)} total, "
        f"pgs={s.get('pgs_total', 0)}, used={_fmt_bytes(s.get('bytes_used'))}/{_fmt_bytes(s.get('bytes_total'))} "
        f"({float(s.get('used_percent') or 0):.1f}%), source={source_label}) ==="
    ]
    if checks:
        lines.append("-- Health Checks --")
        for chk in checks[:20]:
            lines.append(f"[{chk.get('severity')}] {chk.get('code')}: {chk.get('summary')}")
    if pools:
        lines.append("-- Pools --")
        for p in pools[:30]:
            lines.append(
                f"{p.get('name')} ({p.get('type') or '-'}, size={p.get('size')}/{p.get('min_size')}, "
                f"pg={p.get('pg_num')}): used={_fmt_bytes(p.get('used_bytes'))} ({float(p.get('used_percent') or 0):.1f}%)"
            )
    abnormal_osds = [o for o in osds if o.get("status") != "up" or not o.get("in")]
    if abnormal_osds:
        lines.append("-- Down / Out OSDs --")
        for o in abnormal_osds[:30]:
            lines.append(
                f"{o.get('name')} (host={o.get('host') or '-'}, class={o.get('device_class') or '-'}): "
                f"status={o.get('status')} in={o.get('in')} used={float(o.get('used_percent') or 0):.1f}%"
            )
    return "\n".join(lines), f"Ceph ({health}, {s.get('osds_up', 0)}/{s.get('osds_total', 0)} OSDs)"


async def _build_hardware_storage_context(
    host: Host, client_context: dict[str, Any]
) -> tuple[str, str]:
    hw_data = client_context.get("hardware_storage")
    source_label = "UI cache"

    if not isinstance(hw_data, dict) or ("raid" not in hw_data and "smart" not in hw_data):
        try:
            hw_data = await agent_client.get_hardware_storage(host)
            source_label = "live agent"
        except AgentError as exc:
            return (
                f"=== RAID & Disks ===\nFailed to fetch hardware storage state from agent: {exc}",
                "RAID & Disks (unavailable)",
            )

    if not hw_data.get("available"):
        reason = hw_data.get("reason") or "Hardware RAID/S.M.A.R.T. monitoring is not active on this host"
        return f"=== RAID & Disks (unavailable) ===\n{reason}", "RAID & Disks (unavailable)"

    overall_health = hw_data.get("health") or "UNKNOWN"
    raid = hw_data.get("raid") or {}
    smart = hw_data.get("smart") or {}
    ctrls = raid.get("controllers") or []
    disks = smart.get("disks") or []

    tools = []
    if raid.get("ssacli_available"):
        tools.append("ssacli")
    if raid.get("perccli_available"):
        tools.append("perccli")
    if smart.get("available"):
        tools.append(f"smartd({'active' if smart.get('smartd_active') else 'inactive'})")

    lines = [
        f"=== Physical Host RAID & Disks (health={overall_health}, tools={','.join(tools) or '-'}, "
        f"controllers={len(ctrls)}, smart_disks={len(disks)}, source={source_label}) ==="
    ]

    for err in (raid.get("errors") or [])[:10]:
        lines.append(f"[RAID CLI Error] {err}")
    for err in (smart.get("errors") or [])[:10]:
        lines.append(f"[SMART CLI Error] {err}")

    if ctrls:
        lines.append("-- RAID Controllers --")
        for c in ctrls[:10]:
            lines.append(
                f"[{c.get('health')}] {c.get('tool')} {c.get('id')} ({c.get('model') or '-'}, "
                f"fw={c.get('firmware_version') or '-'}): ctrl={c.get('controller_status') or '-'}, "
                f"cache={c.get('cache_status') or '-'}, battery={c.get('battery_status') or '-'}"
            )
            for ld in (c.get("logical_drives") or [])[:30]:
                lines.append(
                    f"  LD {ld.get('id')} ({ld.get('array') or '-'}, {ld.get('raid_level') or '-'}, "
                    f"{ld.get('size') or '-'}, dev={ld.get('disk_name') or '-'}): "
                    f"status={ld.get('status')} health={ld.get('health')}"
                )
            for pd in (c.get("physical_drives") or [])[:60]:
                temp_str = f"{pd.get('temperature_c')}C" if pd.get("temperature_c") is not None else "-"
                wear_str = f"{pd.get('wear_remaining_pct')}%" if pd.get("wear_remaining_pct") is not None else "-"
                if pd.get("health") != "OK" or pd.get("smart_alert") or (pd.get("media_error_count") or 0) > 0:
                    lines.append(
                        f"  PD {pd.get('location')} [{pd.get('health')}] ({pd.get('array') or '-'}, "
                        f"{pd.get('interface') or '-'}, {pd.get('size') or '-'}, model={pd.get('model') or '-'}): "
                        f"status={pd.get('status')}, temp={temp_str}, wear_rem={wear_str}, "
                        f"media_err={pd.get('media_error_count')}, pred_fail={pd.get('predictive_failure_count')}, "
                        f"smart_alert={pd.get('smart_alert')}"
                    )

    if disks:
        lines.append("-- S.M.A.R.T. Disks --")
        for d in disks[:60]:
            temp_str = f"{d.get('temperature_c')}C" if d.get("temperature_c") is not None else "-"
            lines.append(
                f"[{d.get('health')}] {d.get('device')} ({d.get('device_type') or d.get('protocol') or '-'}, "
                f"{d.get('media_type') or '-'}, model={d.get('model') or '-'}, sn={d.get('serial_number') or '-'}): "
                f"passed={d.get('smart_passed')}, temp={temp_str}, poh={d.get('power_on_hours')}, "
                f"realloc={d.get('reallocated_sectors')}, pending={d.get('pending_sectors')}, "
                f"uncorr={d.get('uncorrectable_sectors')}, wear_used={d.get('wear_percent_used')}%, "
                f"media_err={d.get('media_errors')}, reason={d.get('health_reason') or '-'}"
            )

    return "\n".join(lines), f"RAID & Disks ({overall_health}, {len(ctrls)} ctrl, {len(disks)} SMART)"


def _build_logs_context(client_context: dict[str, Any]) -> tuple[str, str]:
    raw_logs = str(client_context.get("logs_text") or "").strip()
    filters = client_context.get("filters") if isinstance(client_context.get("filters"), dict) else {}
    if len(raw_logs) > 12000:
        raw_logs = "...(truncated)...\n" + raw_logs[-12000:]

    line_count = len(raw_logs.splitlines()) if raw_logs else 0
    lines = ["=== Logs ==="]
    if filters:
        lines.append("Filters: " + json.dumps(filters, ensure_ascii=False))
    if raw_logs and raw_logs != "Select criteria and click Search or Start Live Tail.":
        lines.append(raw_logs)
    else:
        lines.append("(No log output currently loaded in the Logs tab.)")
        line_count = 0

    return "\n".join(lines), f"Logs ({line_count} lines)"


def _build_console_context(client_context: dict[str, Any]) -> tuple[str, str]:
    raw = str(client_context.get("console_text") or "")
    cleaned = _ANSI_RE.sub("", raw).strip()
    if len(cleaned) > 8000:
        cleaned = "...(truncated)...\n" + cleaned[-8000:]

    line_count = len(cleaned.splitlines()) if cleaned else 0
    connected = bool(client_context.get("connected"))
    lines = [
        f"=== Remote Console (connected={connected}) ===",
        cleaned if cleaned else "(Console buffer is empty.)",
    ]
    return "\n".join(lines), f"Console ({line_count} lines)"


async def build_host_context(
    db: Session,
    host: Host,
    tab: str,
    client_context: dict[str, Any] | None = None,
) -> tuple[str, str]:
    ctx = client_context or {}
    header = _build_host_header(host)

    if tab == "resources":
        body, summary = _build_resources_context(db, host, ctx)
    elif tab == "sbom":
        body, summary = _build_sbom_context(db, host, ctx)
    elif tab == "processes":
        body, summary = await _build_processes_context(host, ctx)
    elif tab == "network":
        body, summary = await _build_network_context(host, ctx)
    elif tab == "docker":
        body, summary = await _build_docker_context(host, ctx)
    elif tab == "proxmox":
        body, summary = await _build_proxmox_context(host, ctx)
    elif tab == "ceph":
        body, summary = await _build_ceph_context(host, ctx)
    elif tab == "hardware_storage":
        body, summary = await _build_hardware_storage_context(host, ctx)
    elif tab == "logs":
        body, summary = _build_logs_context(ctx)
    elif tab == "console":
        body, summary = _build_console_context(ctx)
    else:
        body, summary = "", f"Host ({host.name})"

    return f"{header}\n\n{body}".strip(), summary


def _build_contents(history: list[AiChatMessage], user_prompt: str) -> list[dict[str, Any]]:
    contents: list[dict[str, Any]] = []
    for msg in history[-20:]:
        role = "model" if msg.role == "model" else "user"
        contents.append({"role": role, "parts": [{"text": msg.content}]})
    contents.append({"role": "user", "parts": [{"text": user_prompt}]})
    return contents


def _extract_text_from_response(data: dict[str, Any]) -> str:
    candidates = data.get("candidates") or []
    if not candidates:
        prompt_fb = data.get("promptFeedback") or {}
        block_reason = prompt_fb.get("blockReason")
        if block_reason:
            raise GeminiError(f"Gemini blocked the request: {block_reason}", status_code=400)
        return ""
    parts = (candidates[0].get("content") or {}).get("parts") or []
    texts = [str(p.get("text")) for p in parts if isinstance(p, dict) and p.get("text")]
    return "".join(texts)


def _format_http_error(resp: httpx.Response, body_text: str, api_key: str) -> GeminiError:
    detail = sanitize_error(body_text, api_key)
    try:
        parsed = json.loads(body_text)
        err_msg = (parsed.get("error") or {}).get("message")
        if err_msg:
            detail = sanitize_error(str(err_msg), api_key)
    except Exception:
        pass
    detail = detail[:500]
    if resp.status_code in (400, 401, 403):
        return GeminiError(f"Gemini API authentication/request error ({resp.status_code}): {detail}", status_code=400)
    if resp.status_code == 404:
        return GeminiError(f"Gemini model or endpoint not found (404): {detail}", status_code=400)
    if resp.status_code == 429:
        return GeminiError(f"Gemini API rate limit exceeded (429): {detail}", status_code=429)
    return GeminiError(f"Gemini API error ({resp.status_code}): {detail}", status_code=502)


def _create_http_client(timeout: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout)


async def test_gemini_connection(
    api_key: str,
    model: str,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    if not api_key:
        raise GeminiError("Gemini API key is not configured.", status_code=400)

    base_url = settings.gemini_api_base_url.rstrip("/")
    url = f"{base_url}/models/{model}:generateContent"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": "Reply with OK."}]}],
        "generationConfig": {"maxOutputTokens": 16, "temperature": 0.0},
    }
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}

    close_client = False
    if http_client is None:
        http_client = _create_http_client(30.0)
        close_client = True

    try:
        resp = await http_client.post(url, headers=headers, json=payload)
        if resp.status_code >= 400:
            raise _format_http_error(resp, resp.text, api_key)
        text = _extract_text_from_response(resp.json()).strip()
        return {"status": "ok", "model": model, "reply": text or "OK"}
    except httpx.HTTPError as exc:
        raise GeminiError(f"Failed to connect to Gemini API: {sanitize_error(str(exc), api_key)}", status_code=502) from exc
    finally:
        if close_client:
            await http_client.aclose()


async def generate_chat_reply(
    api_key: str,
    model: str,
    history: list[AiChatMessage],
    user_message: str,
    context_text: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> str:
    if not api_key:
        raise GeminiError("Gemini API key is not configured. Configure it in Settings.", status_code=400)

    prompt = user_message
    if context_text:
        prompt = f"[HostOps Context]\n{context_text}\n\n[User Question]\n{user_message}"

    base_url = settings.gemini_api_base_url.rstrip("/")
    url = f"{base_url}/models/{model}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
        "contents": _build_contents(history, prompt),
        "generationConfig": {"temperature": 0.2},
    }
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}

    close_client = False
    if http_client is None:
        http_client = _create_http_client(90.0)
        close_client = True

    try:
        resp = await http_client.post(url, headers=headers, json=payload)
        if resp.status_code >= 400:
            raise _format_http_error(resp, resp.text, api_key)
        reply = _extract_text_from_response(resp.json()).strip()
        return reply or "(Empty response from Gemini)"
    except httpx.HTTPError as exc:
        raise GeminiError(f"Gemini request failed: {sanitize_error(str(exc), api_key)}", status_code=502) from exc
    finally:
        if close_client:
            await http_client.aclose()


async def stream_chat_reply(
    api_key: str,
    model: str,
    history: list[AiChatMessage],
    user_message: str,
    context_text: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> AsyncIterator[str]:
    if not api_key:
        raise GeminiError("Gemini API key is not configured. Configure it in Settings.", status_code=400)

    prompt = user_message
    if context_text:
        prompt = f"[HostOps Context]\n{context_text}\n\n[User Question]\n{user_message}"

    base_url = settings.gemini_api_base_url.rstrip("/")
    url = f"{base_url}/models/{model}:streamGenerateContent?alt=sse"
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
        "contents": _build_contents(history, prompt),
        "generationConfig": {"temperature": 0.2},
    }
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}

    close_client = False
    if http_client is None:
        http_client = _create_http_client(90.0)
        close_client = True

    try:
        async with http_client.stream("POST", url, headers=headers, json=payload) as resp:
            if resp.status_code >= 400:
                body = (await resp.aread()).decode("utf-8", errors="replace")
                raise _format_http_error(resp, body, api_key)

            async for line in resp.aiter_lines():
                if not line:
                    continue
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if not data_str or data_str == "[DONE]":
                    continue
                try:
                    chunk_obj = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                chunk_text = _extract_text_from_response(chunk_obj)
                if chunk_text:
                    yield chunk_text
    except httpx.HTTPError as exc:
        raise GeminiError(f"Gemini stream failed: {sanitize_error(str(exc), api_key)}", status_code=502) from exc
    finally:
        if close_client:
            await http_client.aclose()


async def generate_console_agent_step(
    api_key: str,
    model: str,
    contents: list[dict[str, Any]],
    include_tools: bool = True,
    http_client: httpx.AsyncClient | None = None,
) -> ConsoleAgentStepResult:
    """Invoke Gemini generateContent for one console-agent turn, preserving raw model parts."""
    if not api_key:
        raise GeminiError("Gemini API key is not configured. Configure it in Settings.", status_code=400)

    base_url = settings.gemini_api_base_url.rstrip("/")
    url = f"{base_url}/models/{model}:generateContent"
    payload: dict[str, Any] = {
        "systemInstruction": {"parts": [{"text": f"{SYSTEM_INSTRUCTION}\n{CONSOLE_AGENT_SYSTEM_INSTRUCTION}"}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.2},
    }
    if include_tools:
        payload["tools"] = CONSOLE_AGENT_TOOLS
        payload["toolConfig"] = {"functionCallingConfig": {"mode": "AUTO"}}

    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}

    close_client = False
    if http_client is None:
        http_client = _create_http_client(90.0)
        close_client = True

    try:
        resp = await http_client.post(url, headers=headers, json=payload)
        if resp.status_code >= 400:
            raise _format_http_error(resp, resp.text, api_key)
        data = resp.json()
    except httpx.HTTPError as exc:
        raise GeminiError(f"Gemini request failed: {sanitize_error(str(exc), api_key)}", status_code=502) from exc
    finally:
        if close_client:
            await http_client.aclose()

    candidates = data.get("candidates") or []
    if not candidates:
        prompt_fb = data.get("promptFeedback") or {}
        block_reason = prompt_fb.get("blockReason")
        if block_reason:
            raise GeminiError(f"Gemini blocked the request: {block_reason}", status_code=400)
        return ConsoleAgentStepResult(assistant_text="", raw_model_parts=[], function_calls=[])

    parts = (candidates[0].get("content") or {}).get("parts") or []
    raw_model_parts = [dict(p) for p in parts if isinstance(p, dict)]
    texts = [str(p.get("text")) for p in raw_model_parts if p.get("text") and not p.get("thought")]

    function_calls: list[dict[str, Any]] = []
    for p in raw_model_parts:
        fc = p.get("functionCall")
        if isinstance(fc, dict) and fc.get("name"):
            args = fc.get("args")
            function_calls.append(
                {
                    "name": str(fc["name"]),
                    "args": dict(args) if isinstance(args, dict) else {},
                    "call_id": str(fc["id"]) if fc.get("id") else None,
                }
            )

    return ConsoleAgentStepResult(
        assistant_text="".join(texts).strip(),
        raw_model_parts=raw_model_parts,
        function_calls=function_calls,
    )
