from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, joinedload

from server.agent_client import AgentError, agent_client
from server.agent_tunnel import tunnel_manager
from server.auth import encrypt_token, record_audit
from server.config import settings
from server.database import SessionLocal
from server.models import AgentUpdateHostResult, AgentUpdateJob, Host, User, utcnow
from server.schemas import AgentBinaryInfoOut, AgentConfigOverride
from server.services.enrollment import decrypt_proxy_url

logger = logging.getLogger("hostops.agent_update")

SUPPORTED_ARCHES: tuple[str, ...] = ("amd64", "arm64", "arm")
ARCH_LABELS: dict[str, str] = {
    "amd64": "Linux x86_64",
    "arm64": "Linux ARM64 (Raspberry Pi 4 64-bit)",
    "arm": "Linux ARMv7 (Raspberry Pi 4 32-bit)",
}
_ARCH_ALIASES: dict[str, str] = {
    "amd64": "amd64",
    "x86_64": "amd64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "arm": "arm",
    "armv7": "arm",
    "armv7l": "arm",
    "armv6l": "arm",
    "armhf": "arm",
}

_BINARY_CACHE: dict[tuple[str, int, int], tuple[str, str]] = {}
_ACTIVE_TASKS: set[asyncio.Task[None]] = set()
_BUILD_LOCK = asyncio.Lock()


class AgentUpdateError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def normalize_arch(raw: str | None) -> str:
    if not raw:
        return ""
    return _ARCH_ALIASES.get(raw.strip().lower(), "")


def require_supported_arch(raw: str | None) -> str:
    norm = normalize_arch(raw)
    if norm not in SUPPORTED_ARCHES:
        raise AgentUpdateError(
            f"Unsupported architecture '{raw}' (supported: {', '.join(SUPPORTED_ARCHES)})",
            400,
        )
    return norm


def _extract_binary_version(bin_path: Path) -> str:
    if not os.access(bin_path, os.X_OK):
        return ""
    try:
        proc = subprocess.run(
            [str(bin_path), "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    out = (proc.stdout or "").strip()
    if not out:
        return ""
    parts = out.split()
    if len(parts) >= 2 and parts[0] == "hostops-agent":
        return parts[1]
    return out[:64]


def _meta_path_for(bin_path: Path) -> Path:
    return bin_path.with_name(bin_path.name + ".meta.json")


def _read_sidecar_version(bin_path: Path, expected_sha256: str) -> str:
    meta_path = _meta_path_for(bin_path)
    if not meta_path.is_file():
        return ""
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    if str(data.get("sha256", "")).lower() != expected_sha256.lower():
        return ""
    return str(data.get("version", "")).strip()[:64]


def _write_sidecar_meta(bin_path: Path, *, arch: str, version: str, sha256_hex: str) -> None:
    meta_path = _meta_path_for(bin_path)
    tmp_meta = meta_path.with_name(f".{meta_path.name}.{uuid.uuid4().hex[:8]}.tmp")
    payload = json.dumps({"version": version, "arch": arch, "sha256": sha256_hex}) + "\n"
    try:
        tmp_meta.write_text(payload, encoding="utf-8")
        os.replace(tmp_meta, meta_path)
    finally:
        if tmp_meta.exists():
            try:
                tmp_meta.unlink()
            except OSError:
                pass


def _compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def get_agent_binary_path(arch: str = "amd64") -> Path:
    norm = require_supported_arch(arch)
    return settings.agent_bin_path / f"hostops-agent-linux-{norm}"


def get_local_agent_binary_info(arch: str = "amd64") -> AgentBinaryInfoOut:
    norm = require_supported_arch(arch)
    bin_path = get_agent_binary_path(norm)
    label = ARCH_LABELS.get(norm, norm)
    if not bin_path.is_file():
        return AgentBinaryInfoOut(exists=False, arch=norm, label=label, filename=bin_path.name)

    st = bin_path.stat()
    meta_path = _meta_path_for(bin_path)
    meta_mtime = meta_path.stat().st_mtime_ns if meta_path.is_file() else 0
    cache_key = (str(bin_path), st.st_mtime_ns, st.st_size + meta_mtime)
    cached = _BINARY_CACHE.get(cache_key)
    if cached is None:
        sha256_hex = _compute_file_sha256(bin_path)
        version = _read_sidecar_version(bin_path, sha256_hex) or _extract_binary_version(bin_path)
        # Evict stale entries for the same path
        for k in [k for k in _BINARY_CACHE if k[0] == str(bin_path)]:
            _BINARY_CACHE.pop(k, None)
        _BINARY_CACHE[cache_key] = (sha256_hex, version)
    else:
        sha256_hex, version = cached

    modified_at = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).replace(tzinfo=None)
    return AgentBinaryInfoOut(
        exists=True,
        arch=norm,
        label=label,
        filename=bin_path.name,
        version=version,
        sha256=sha256_hex,
        size_bytes=st.st_size,
        modified_at=modified_at,
    )


def list_local_agent_binaries() -> list[AgentBinaryInfoOut]:
    return [get_local_agent_binary_info(arch) for arch in SUPPORTED_ARCHES]


async def build_agent_binaries(
    db: Session,
    *,
    user: User,
    arches: list[str],
    version: str,
    ip_address: str = "",
) -> list[AgentBinaryInfoOut]:
    target_arches: list[str] = []
    for raw_arch in arches:
        norm = require_supported_arch(raw_arch)
        if norm not in target_arches:
            target_arches.append(norm)
    if not target_arches:
        raise AgentUpdateError("At least one target architecture is required", 400)

    if _BUILD_LOCK.locked():
        raise AgentUpdateError("Agent binary build is already in progress", 409)

    go_bin = shutil.which("go")
    if not go_bin:
        raise AgentUpdateError("Go toolchain ('go') not found on server", 500)

    src_dir = settings.agent_src_path
    if not (src_dir / "go.mod").is_file():
        raise AgentUpdateError(f"Agent source directory not found: {src_dir}", 500)

    bin_dir = settings.agent_bin_path
    bin_dir.mkdir(parents=True, exist_ok=True)

    built: list[AgentBinaryInfoOut] = []
    async with _BUILD_LOCK:
        for arch in target_arches:
            final_path = get_agent_binary_path(arch)
            tmp_path = bin_dir / f".{final_path.name}.{uuid.uuid4().hex[:8]}.tmp"

            env = os.environ.copy()
            env["CGO_ENABLED"] = "0"
            env["GOOS"] = "linux"
            env["GOARCH"] = arch
            if arch == "arm":
                env["GOARM"] = "7"
            else:
                env.pop("GOARM", None)

            ldflags = f"-s -w -X main.version={version}"
            try:
                proc = await asyncio.create_subprocess_exec(
                    go_bin,
                    "build",
                    "-trimpath",
                    f"-ldflags={ldflags}",
                    "-o",
                    str(tmp_path),
                    "./cmd/hostops-agent",
                    cwd=str(src_dir),
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    stdout_b, stderr_b = await asyncio.wait_for(
                        proc.communicate(),
                        timeout=max(10, settings.agent_build_timeout_sec),
                    )
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    raise AgentUpdateError(
                        f"go build ({arch}) timed out after {settings.agent_build_timeout_sec}s",
                        504,
                    )

                if proc.returncode != 0:
                    err_text = (stderr_b or stdout_b).decode("utf-8", errors="replace").strip()[:500]
                    raise AgentUpdateError(f"go build ({arch}) failed: {err_text}", 500)

                os.chmod(tmp_path, 0o755)
                os.replace(tmp_path, final_path)
                sha256_hex = await asyncio.to_thread(_compute_file_sha256, final_path)
                _write_sidecar_meta(final_path, arch=arch, version=version, sha256_hex=sha256_hex)
                for k in [k for k in _BINARY_CACHE if k[0] == str(final_path)]:
                    _BINARY_CACHE.pop(k, None)
                built.append(get_local_agent_binary_info(arch))
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

    record_audit(
        db,
        user,
        "agent.binary.build",
        target=",".join(target_arches),
        detail=f"version={version} built={','.join(f'{b.arch}:{b.sha256[:12]}' for b in built)}",
        ip_address=ip_address,
    )
    return built


@dataclass
class _HostUpdatePlan:
    run_binary: bool
    bin_path: Path | None = None
    target_sha256: str = ""
    target_version: str = ""


def build_host_config_patch(
    host: Host,
    *,
    sync_host_config: bool,
    config_override: AgentConfigOverride | None,
) -> tuple[dict[str, Any], list[str]]:
    """Build per-host config patch dict and sorted key names (no secret values)."""
    patch: dict[str, Any] = {}

    if sync_host_config:
        console_user = (host.console_user or "").strip()
        if console_user:
            patch["console_user"] = console_user
        if getattr(host, "connection_mode", "direct") == "reverse":
            patch["proxy_url"] = decrypt_proxy_url(getattr(host, "proxy_url_enc", ""))
            if settings.public_url.strip():
                patch["server_url"] = settings.public_url.strip().rstrip("/")

    if config_override is not None:
        common_fields = (
            "console_enabled",
            "console_user",
            "console_allowed_users",
            "console_shell",
            "console_idle_timeout_minutes",
            "console_max_sessions",
            "sbom_scan_paths",
            "sbom_max_depth",
            "sbom_include_docker",
            "sbom_docker_scan_paths",
            "sbom_docker_max_containers",
            "logs_enable_journald",
            "logs_allowed_paths",
            "file_audit_enabled",
            "file_audit_watch_paths",
            "file_audit_watch_docker",
        )
        for field in common_fields:
            val = getattr(config_override, field)
            if val is not None:
                patch[field] = list(val) if isinstance(val, list) else val

        if config_override.clear_proxy_url:
            patch["proxy_url"] = ""
        elif config_override.proxy_url is not None:
            patch["proxy_url"] = config_override.proxy_url

        if getattr(host, "connection_mode", "direct") == "reverse":
            for field in (
                "server_url",
                "server_tls_verify",
                "reconnect_initial_sec",
                "reconnect_max_sec",
            ):
                val = getattr(config_override, field)
                if val is not None:
                    patch[field] = val
        else:
            if config_override.allowed_ips is not None:
                patch["allowed_ips"] = list(config_override.allowed_ips)

    return patch, sorted(patch.keys())


def recover_interrupted_jobs(db: Session) -> int:
    """Mark any stale running update jobs from an earlier process as failed."""
    running_jobs = (
        db.query(AgentUpdateJob)
        .options(joinedload(AgentUpdateJob.results))
        .filter(AgentUpdateJob.status == "running")
        .all()
    )
    if not running_jobs:
        return 0

    now = utcnow()
    for job in running_jobs:
        for res in job.results:
            if res.status in ("pending", "uploading", "restarting", "configuring", "verifying"):
                res.status = "failed"
                res.message = "Interrupted by server restart"
                res.finished_at = now
        _refresh_job_counts(job)
        job.status = "failed"
        job.finished_at = now
    db.commit()
    return len(running_jobs)


def _refresh_job_counts(job: AgentUpdateJob) -> None:
    job.success_count = sum(1 for r in job.results if r.status == "succeeded")
    job.failed_count = sum(1 for r in job.results if r.status == "failed")
    job.skipped_count = sum(1 for r in job.results if r.status == "skipped")


def _host_effective_arch(host: Host) -> str:
    if not host.arch:
        return "amd64"
    return normalize_arch(host.arch)


def _select_target_hosts(
    db: Session,
    *,
    scope: str,
    host_ids: list[str],
    bins_by_arch: dict[str, AgentBinaryInfoOut],
    force: bool,
    skip_binary: bool = False,
) -> list[Host]:
    if scope == "selected":
        unique_ids = list(dict.fromkeys(h.strip() for h in host_ids if h.strip()))
        if not unique_ids:
            raise AgentUpdateError("At least one host_id is required when scope is 'selected'", 400)
        hosts = db.query(Host).filter(Host.id.in_(unique_ids)).order_by(Host.name.asc()).all()
        if not hosts:
            raise AgentUpdateError("No matching hosts found", 404)
        return hosts

    if scope == "outdated":
        if skip_binary:
            raise AgentUpdateError("scope='outdated' cannot be combined with Config Only", 400)
        hosts = db.query(Host).filter(Host.status == "online").order_by(Host.name.asc()).all()
        selected: list[Host] = []
        for h in hosts:
            h_arch = _host_effective_arch(h)
            b = bins_by_arch.get(h_arch)
            if not b or not b.exists:
                continue
            if force or h.agent_sha256 != b.sha256:
                selected.append(h)
        if not selected:
            raise AgentUpdateError("No outdated online hosts with available binaries found", 400)
        return selected

    hosts = db.query(Host).order_by(Host.name.asc()).all()
    if not hosts:
        raise AgentUpdateError("No hosts registered", 400)
    return hosts


def _classify_host_initial(
    host: Host,
    bins_by_arch: dict[str, AgentBinaryInfoOut],
    *,
    force: bool,
    skip_binary: bool,
    apply_config: bool,
) -> tuple[str, str, str, bool]:
    if host.status != "online":
        return "skipped", f"Skipped (host status is {host.status})", "", False
    if skip_binary:
        return "pending", "Queued for config override (config only)", "", False

    h_arch = _host_effective_arch(host)
    if not h_arch or h_arch not in bins_by_arch:
        return "skipped", f"Skipped (unsupported arch: {host.arch})", "", False
    bin_info = bins_by_arch[h_arch]
    if not bin_info.exists:
        return "skipped", f"Skipped (binary not built for arch: {h_arch})", h_arch, False
    if (not force) and host.agent_sha256 and host.agent_sha256 == bin_info.sha256:
        if apply_config:
            return "pending", "Queued for config override (binary already up to date)", h_arch, False
        return "skipped", "Already up to date (SHA-256 matches)", h_arch, False
    msg = f"Queued for update + config ({h_arch})" if apply_config else f"Queued for update ({h_arch})"
    return "pending", msg, h_arch, True


def start_bulk_update_job(
    db: Session,
    *,
    user: User,
    scope: str,
    host_ids: list[str],
    force: bool,
    concurrency: int,
    skip_binary: bool = False,
    sync_host_config: bool = False,
    config_override: AgentConfigOverride | None = None,
    ip_address: str = "",
) -> AgentUpdateJob:
    apply_config = bool(
        sync_host_config or (config_override is not None and config_override.has_overrides())
    )
    if skip_binary and not apply_config:
        raise AgentUpdateError(
            "Config override or sync_host_config is required when skip_binary is true",
            400,
        )

    bins_by_arch = {b.arch: b for b in list_local_agent_binaries()}
    available_bins = [b for b in bins_by_arch.values() if b.exists]
    if (not skip_binary) and not available_bins:
        raise AgentUpdateError("Agent binary not built yet (build at least one architecture first)", 404)

    existing_running = db.query(AgentUpdateJob.id).filter(AgentUpdateJob.status == "running").first()
    if existing_running:
        raise AgentUpdateError("Another agent update job is already running", 409)

    hosts = _select_target_hosts(
        db,
        scope=scope,
        host_ids=host_ids,
        bins_by_arch=bins_by_arch,
        force=force,
        skip_binary=skip_binary,
    )

    pending_targets: dict[str, _HostUpdatePlan] = {}
    pending_arches: set[str] = set()
    results_to_add: list[AgentUpdateHostResult] = []
    job_id = uuid.uuid4().hex[:12]

    for h in hosts:
        init_status, init_msg, h_arch, run_binary = _classify_host_initial(
            h,
            bins_by_arch,
            force=force,
            skip_binary=skip_binary,
            apply_config=apply_config,
        )
        now = utcnow() if init_status == "skipped" else None
        res = AgentUpdateHostResult(
            job_id=job_id,
            host_id=h.id,
            host_name=h.name,
            status=init_status,
            previous_version=h.agent_version,
            previous_sha256=h.agent_sha256,
            message=init_msg,
            finished_at=now,
        )
        results_to_add.append(res)
        if init_status == "pending":
            if run_binary:
                b = bins_by_arch[h_arch]
                pending_arches.add(h_arch)
                pending_targets[h.id] = _HostUpdatePlan(
                    run_binary=True,
                    bin_path=get_agent_binary_path(h_arch),
                    target_sha256=b.sha256,
                    target_version=b.version,
                )
            else:
                pending_targets[h.id] = _HostUpdatePlan(
                    run_binary=False,
                    target_sha256=h.agent_sha256 or "",
                    target_version=h.agent_version or "",
                )

    if skip_binary:
        target_arch = "config"
        target_sha256 = ""
        target_version = "config-only"
    elif len(pending_arches) == 1:
        sole_arch = next(iter(pending_arches))
        b = bins_by_arch[sole_arch]
        target_arch = sole_arch
        target_sha256 = b.sha256
        target_version = b.version
    elif len(pending_arches) > 1:
        target_arch = "multi"
        target_sha256 = ""
        vers = sorted({bins_by_arch[a].version for a in pending_arches if bins_by_arch[a].version})
        target_version = ",".join(vers)[:64]
    else:
        fallback = bins_by_arch["amd64"] if bins_by_arch["amd64"].exists else available_bins[0]
        target_arch = fallback.arch
        target_sha256 = fallback.sha256
        target_version = fallback.version

    job = AgentUpdateJob(
        id=job_id,
        created_by=user.username,
        status="running",
        target_version=target_version,
        target_sha256=target_sha256,
        target_arch=target_arch,
        force=force,
        apply_config=apply_config,
        skip_binary=skip_binary,
        concurrency=concurrency,
        total_count=len(hosts),
    )
    job.results.extend(results_to_add)
    db.add(job)

    _refresh_job_counts(job)
    if not pending_targets:
        job.status = "completed"
        job.finished_at = utcnow()

    db.commit()
    db.refresh(job)

    override_keys: list[str] = []
    if config_override is not None:
        if config_override.clear_proxy_url:
            override_keys.append("proxy_url")
        for fname in (
            "console_enabled",
            "console_user",
            "console_allowed_users",
            "console_shell",
            "console_idle_timeout_minutes",
            "console_max_sessions",
            "proxy_url",
            "server_url",
            "server_tls_verify",
            "reconnect_initial_sec",
            "reconnect_max_sec",
            "sbom_scan_paths",
            "sbom_max_depth",
            "sbom_include_docker",
            "sbom_docker_scan_paths",
            "sbom_docker_max_containers",
            "logs_enable_journald",
            "logs_allowed_paths",
            "allowed_ips",
        ):
            if getattr(config_override, fname) is not None and fname not in override_keys:
                override_keys.append(fname)

    record_audit(
        db,
        user,
        "agent.bulk_update.start",
        target=f"job={job.id}",
        detail=(
            f"scope={scope} arch={target_arch} total={job.total_count} queued={len(pending_targets)} "
            f"skipped={job.skipped_count} force={force} apply_config={apply_config} "
            f"skip_binary={skip_binary} sync_host_config={sync_host_config}"
            + (f" override_keys={','.join(sorted(override_keys))}" if override_keys else "")
        ),
        ip_address=ip_address,
    )

    if pending_targets:
        task = asyncio.create_task(
            run_bulk_update_job(
                job.id,
                host_targets=pending_targets,
                concurrency=concurrency,
                apply_config=apply_config,
                sync_host_config=sync_host_config,
                config_override=config_override,
                user_id=user.id,
                username=user.username,
                ip_address=ip_address,
            )
        )
        _ACTIVE_TASKS.add(task)
        task.add_done_callback(_ACTIVE_TASKS.discard)

    return job


def _mark_host_result(
    job_id: str,
    host_id: str,
    *,
    status: str,
    message: str,
    finished: bool = False,
    new_version: str | None = None,
    new_sha256: str | None = None,
) -> None:
    with SessionLocal() as db:
        res = (
            db.query(AgentUpdateHostResult)
            .filter(AgentUpdateHostResult.job_id == job_id, AgentUpdateHostResult.host_id == host_id)
            .first()
        )
        if not res:
            return
        res.status = status
        res.message = message[:500]
        if res.started_at is None:
            res.started_at = utcnow()
        if new_version is not None:
            res.new_version = new_version
        if new_sha256 is not None:
            res.new_sha256 = new_sha256
        if finished:
            res.finished_at = utcnow()
        db.commit()


async def _wait_and_verify_agent(
    job_id: str,
    host_id: str,
    *,
    expected_sha256: str = "",
    staged_ver: str = "",
    prev_tunnel: object | None = None,
    verify_message: str = "Verifying restarted agent...",
) -> tuple[dict[str, Any] | None, str]:
    restart_wait = settings.agent_update_restart_wait_sec
    if restart_wait > 0:
        await asyncio.sleep(restart_wait)

    with SessionLocal() as db:
        host_mode_row = db.get(Host, host_id)
        is_reverse = bool(host_mode_row and host_mode_row.connection_mode == "reverse")

    if is_reverse and prev_tunnel is not None and restart_wait > 0:
        for _ in range(20):
            if tunnel_manager.get(host_id) is not prev_tunnel:
                break
            await asyncio.sleep(0.1)

    _mark_host_result(job_id, host_id, status="verifying", message=verify_message)

    deadline = time.monotonic() + max(5, settings.agent_update_verify_timeout_sec)
    if is_reverse:
        remaining = max(1.0, deadline - time.monotonic())
        await tunnel_manager.wait_for_connection(host_id, timeout=remaining)

    last_err = ""
    while True:
        try:
            with SessionLocal() as db:
                host = db.get(Host, host_id)
                if not host:
                    return None, "Host record not found"
                info = await agent_client.get_info(host)
                got_sha = str(info.get("binary_sha256", "")).lower()
                got_ver = str(info.get("agent_version", "")) or staged_ver

                if (not expected_sha256) or (got_sha == expected_sha256.lower()):
                    host.hostname = str(info.get("hostname", host.hostname))
                    host.machine_id = str(info.get("machine_id", host.machine_id))
                    host.os_name = str(info.get("os_name", host.os_name))
                    host.os_version = str(info.get("os_version", host.os_version))
                    host.kernel = str(info.get("kernel", host.kernel))
                    host.arch = str(info.get("arch", host.arch))
                    host.agent_version = got_ver
                    host.agent_sha256 = got_sha
                    host.console_enabled = bool(info.get("console_enabled", host.console_enabled))
                    now = utcnow()
                    host.set_status("online", changed_at=now)
                    host.last_error = ""
                    host.last_seen_at = now
                    db.commit()
                    return info, ""

                last_err = f"Agent reported sha256={got_sha[:12] or 'empty'}, expected {expected_sha256[:12]}"
        except AgentError as exc:
            last_err = str(exc)
        except Exception as exc:
            last_err = str(exc)

        if time.monotonic() >= deadline:
            break
        await asyncio.sleep(max(0.05, settings.agent_update_poll_interval_sec))

    timeout_msg = f"Verification timed out after {settings.agent_update_verify_timeout_sec}s: {last_err}"[:500]
    return None, timeout_msg


async def _update_single_host(
    job_id: str,
    host_id: str,
    *,
    plan: _HostUpdatePlan,
    apply_config: bool,
    sync_host_config: bool,
    config_override: AgentConfigOverride | None,
    user_id: int | None,
    username: str,
    ip_address: str,
) -> None:
    def _record_host_audit(status_label: str, host_name: str, detail: str) -> None:
        with SessionLocal() as adb:
            u = adb.get(User, user_id) if user_id is not None else None
            record_audit(
                adb,
                u,
                "agent.update",
                host_id=host_id,
                target=host_name,
                detail=f"job={job_id} status={status_label} {detail}".strip(),
                ip_address=ip_address,
            )

    with SessionLocal() as db:
        res = (
            db.query(AgentUpdateHostResult)
            .filter(AgentUpdateHostResult.job_id == job_id, AgentUpdateHostResult.host_id == host_id)
            .first()
        )
        host = db.get(Host, host_id)
        if not res or not host:
            return
        host_name = host.name
        is_reverse = getattr(host, "connection_mode", "direct") == "reverse"

    verified_ver = plan.target_version
    verified_sha = plan.target_sha256

    # Step 1: Binary self-update (when needed)
    if plan.run_binary and plan.bin_path is not None:
        _mark_host_result(
            job_id,
            host_id,
            status="uploading",
            message=f"Uploading {plan.bin_path.name} to agent...",
        )
        prev_tunnel = tunnel_manager.get(host_id) if is_reverse else None

        try:
            with SessionLocal() as db:
                host = db.get(Host, host_id)
                if not host:
                    return
                push_res = await agent_client.push_agent_update(
                    host,
                    plan.bin_path,
                    expected_sha256=plan.target_sha256,
                    expected_version=plan.target_version,
                )
        except AgentError as exc:
            if exc.status_code == 404:
                err_msg = (
                    "Agent returned HTTP 404 (self-update endpoint not supported by this version; "
                    "re-run Install Script once to upgrade)"
                )
            else:
                err_msg = str(exc)[:500]
            _mark_host_result(job_id, host_id, status="failed", message=err_msg, finished=True)
            _record_host_audit("failed", host_name, err_msg)
            return
        except Exception as exc:
            err_msg = f"Unexpected push error: {exc}"[:500]
            _mark_host_result(job_id, host_id, status="failed", message=err_msg, finished=True)
            _record_host_audit("failed", host_name, err_msg)
            return

        staged_ver = str(push_res.get("new_version") or plan.target_version)
        _mark_host_result(
            job_id,
            host_id,
            status="restarting",
            new_version=staged_ver,
            message="Binary staged; waiting for agent service restart...",
        )

        info, verify_err = await _wait_and_verify_agent(
            job_id,
            host_id,
            expected_sha256=plan.target_sha256,
            staged_ver=staged_ver,
            prev_tunnel=prev_tunnel,
            verify_message="Verifying restarted agent version and SHA-256...",
        )
        if info is None:
            _mark_host_result(job_id, host_id, status="failed", message=verify_err, finished=True)
            _record_host_audit("failed", host_name, verify_err)
            return

        verified_ver = str(info.get("agent_version", "")) or staged_ver
        verified_sha = str(info.get("binary_sha256", "")).lower() or plan.target_sha256

        if not apply_config:
            _mark_host_result(
                job_id,
                host_id,
                status="succeeded",
                new_version=verified_ver,
                new_sha256=verified_sha,
                message="Updated and verified",
                finished=True,
            )
            _record_host_audit(
                "succeeded",
                host_name,
                f"version={verified_ver} sha256={verified_sha[:12]}",
            )
            return

    # Step 2: Config override push + restart + verify
    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            return
        is_reverse = getattr(host, "connection_mode", "direct") == "reverse"
        patch, patch_keys = build_host_config_patch(
            host,
            sync_host_config=sync_host_config,
            config_override=config_override,
        )

    if not patch:
        if plan.run_binary:
            _mark_host_result(
                job_id,
                host_id,
                status="succeeded",
                new_version=verified_ver,
                new_sha256=verified_sha,
                message="Updated and verified (no config changes for this host)",
                finished=True,
            )
            _record_host_audit(
                "succeeded",
                host_name,
                f"version={verified_ver} sha256={verified_sha[:12]}",
            )
        else:
            _mark_host_result(
                job_id,
                host_id,
                status="skipped",
                new_version=verified_ver,
                new_sha256=verified_sha,
                message="No applicable config overrides for this host",
                finished=True,
            )
        return

    keys_label = ", ".join(patch_keys)
    _mark_host_result(
        job_id,
        host_id,
        status="configuring",
        new_version=verified_ver if plan.run_binary else None,
        new_sha256=verified_sha if plan.run_binary else None,
        message=f"Applying config overrides ({keys_label})...",
    )
    prev_tunnel = tunnel_manager.get(host_id) if is_reverse else None

    try:
        with SessionLocal() as db:
            host = db.get(Host, host_id)
            if not host:
                return
            push_cfg_res = await agent_client.push_agent_config(
                host,
                {**patch, "restart": True},
            )
    except AgentError as exc:
        if exc.status_code == 404:
            err_msg = (
                "Agent returned HTTP 404 (remote config override not supported by this version; "
                "run Binary + Config update to upgrade first)"
            )
        else:
            err_msg = str(exc)[:500]
        _mark_host_result(job_id, host_id, status="failed", message=err_msg, finished=True)
        _record_host_audit("failed", host_name, err_msg)
        return
    except Exception as exc:
        err_msg = f"Unexpected config push error: {exc}"[:500]
        _mark_host_result(job_id, host_id, status="failed", message=err_msg, finished=True)
        _record_host_audit("failed", host_name, err_msg)
        return

    should_restart = bool(push_cfg_res.get("restart", True))
    if should_restart:
        _mark_host_result(
            job_id,
            host_id,
            status="restarting",
            message=f"Config applied ({keys_label}); waiting for agent restart...",
        )

    info, verify_err = await _wait_and_verify_agent(
        job_id,
        host_id,
        expected_sha256=plan.target_sha256 if plan.run_binary else "",
        staged_ver=verified_ver,
        prev_tunnel=prev_tunnel,
        verify_message="Verifying agent connectivity after config override...",
    )
    if info is None:
        _mark_host_result(job_id, host_id, status="failed", message=verify_err, finished=True)
        _record_host_audit("failed", host_name, verify_err)
        return

    final_ver = str(info.get("agent_version", "")) or verified_ver
    final_sha = str(info.get("binary_sha256", "")).lower() or verified_sha

    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if host:
            host.console_enabled = bool(info.get("console_enabled", host.console_enabled))
            if "console_user" in patch:
                host.console_user = str(patch["console_user"]).strip()
            if "proxy_url" in patch:
                raw_proxy = str(patch["proxy_url"] or "").strip()
                host.proxy_url_enc = encrypt_token(raw_proxy) if raw_proxy else ""
            db.commit()

    done_msg = (
        f"Updated and verified (config: {keys_label})"
        if plan.run_binary
        else f"Config applied and verified ({keys_label})"
    )
    _mark_host_result(
        job_id,
        host_id,
        status="succeeded",
        new_version=final_ver,
        new_sha256=final_sha,
        message=done_msg,
        finished=True,
    )
    audit_detail = f"config_keys={','.join(patch_keys)}"
    if plan.run_binary:
        audit_detail = f"version={final_ver} sha256={final_sha[:12]} {audit_detail}"
    _record_host_audit("succeeded", host_name, audit_detail)


async def run_bulk_update_job(
    job_id: str,
    *,
    host_targets: dict[str, _HostUpdatePlan],
    concurrency: int,
    apply_config: bool = False,
    sync_host_config: bool = False,
    config_override: AgentConfigOverride | None = None,
    user_id: int | None,
    username: str,
    ip_address: str,
) -> None:
    sem = asyncio.Semaphore(max(1, concurrency))
    with SessionLocal() as db:
        pending_ids = [
            r.host_id
            for r in db.query(AgentUpdateHostResult)
            .filter(AgentUpdateHostResult.job_id == job_id, AgentUpdateHostResult.status == "pending")
            .order_by(AgentUpdateHostResult.id.asc())
            .all()
            if r.host_id in host_targets
        ]

    async def _worker(hid: str) -> None:
        plan = host_targets[hid]
        async with sem:
            await _update_single_host(
                job_id,
                hid,
                plan=plan,
                apply_config=apply_config,
                sync_host_config=sync_host_config,
                config_override=config_override,
                user_id=user_id,
                username=username,
                ip_address=ip_address,
            )

    try:
        if pending_ids:
            await asyncio.gather(*(_worker(hid) for hid in pending_ids))
    except asyncio.CancelledError:
        with SessionLocal() as db:
            job = (
                db.query(AgentUpdateJob)
                .options(joinedload(AgentUpdateJob.results))
                .filter(AgentUpdateJob.id == job_id)
                .first()
            )
            if job:
                now = utcnow()
                for r in job.results:
                    if r.status in ("pending", "uploading", "restarting", "configuring", "verifying"):
                        r.status = "failed"
                        r.message = "Cancelled on server shutdown"
                        r.finished_at = now
                _refresh_job_counts(job)
                job.status = "failed"
                job.finished_at = now
                db.commit()
        raise
    except Exception:
        logger.exception("Unexpected error in bulk update job %s", job_id)

    with SessionLocal() as db:
        job = (
            db.query(AgentUpdateJob)
            .options(joinedload(AgentUpdateJob.results))
            .filter(AgentUpdateJob.id == job_id)
            .first()
        )
        if not job:
            return
        _refresh_job_counts(job)
        if job.failed_count == 0:
            job.status = "completed"
        elif job.success_count > 0:
            job.status = "partial_failed"
        else:
            job.status = "failed"
        job.finished_at = utcnow()
        db.commit()

        u = db.get(User, user_id) if user_id is not None else None
        record_audit(
            db,
            u,
            "agent.bulk_update.finish",
            target=f"job={job.id}",
            detail=(
                f"status={job.status} succeeded={job.success_count} "
                f"failed={job.failed_count} skipped={job.skipped_count}"
            ),
            ip_address=ip_address,
        )


async def shutdown_active_update_jobs() -> None:
    tasks = list(_ACTIVE_TASKS)
    if not tasks:
        return
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
