from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlparse
from pydantic import BaseModel, Field, model_validator


def validate_proxy_url(raw: str) -> str:
    val = raw.strip()
    if not val:
        return ""
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError("proxy_url contains invalid control characters")
    parsed = urlparse(val)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("proxy_url scheme must be http or https")
    if not parsed.hostname:
        raise ValueError("proxy_url must include a host")
    return val


class HostGroupBriefOut(BaseModel):
    id: str
    name: str
    is_system: bool = False


class HostGroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=500)


class HostGroupUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=500)


class HostGroupOut(BaseModel):
    id: str
    name: str
    description: str
    is_system: bool
    host_count: int = 0
    created_at: datetime


class HostCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    connection_mode: Literal["direct", "reverse"] = "direct"
    endpoint_url: str = Field(default="", max_length=512)
    api_token: str = ""
    proxy_url: str = Field(default="", max_length=512)
    tls_verify: bool = True
    tls_fingerprint: str = ""
    poll_interval_sec: int = Field(default=15, ge=5, le=3600)
    tags: list[str] = Field(default_factory=list)
    group_ids: list[str] = Field(default_factory=list)
    listen_addr: str = ""
    allowed_ips: list[str] = Field(default_factory=list)
    console_user: str = ""
    issue_enrollment_token: bool = True

    @model_validator(mode="after")
    def _validate_connection(self) -> HostCreate:
        self.proxy_url = validate_proxy_url(self.proxy_url)
        if self.connection_mode == "reverse":
            self.endpoint_url = ""
        else:
            if not self.endpoint_url.strip():
                raise ValueError("endpoint_url is required for direct connection mode")
        return self


class HostUpdate(BaseModel):
    name: str | None = None
    connection_mode: Literal["direct", "reverse"] | None = None
    endpoint_url: str | None = None
    api_token: str | None = None
    proxy_url: str | None = Field(default=None, max_length=512)
    clear_proxy_url: bool = False
    tls_verify: bool | None = None
    tls_fingerprint: str | None = None
    poll_interval_sec: int | None = Field(default=None, ge=5, le=3600)
    console_user: str | None = Field(default=None, max_length=64)
    tags: list[str] | None = None
    group_ids: list[str] | None = None

    @model_validator(mode="after")
    def _validate_proxy(self) -> HostUpdate:
        if self.proxy_url is not None:
            self.proxy_url = validate_proxy_url(self.proxy_url)
        return self


class HostOut(BaseModel):
    id: str
    name: str
    hostname: str
    machine_id: str
    connection_mode: str = "direct"
    endpoint_url: str
    proxy_url: str = ""
    proxy_configured: bool = False
    last_connected_ip: str = ""
    tunnel_connected: bool = False
    tls_verify: bool
    tls_fingerprint: str
    poll_interval_sec: int
    tags: list[str]
    groups: list[HostGroupBriefOut] = Field(default_factory=list)
    os_name: str
    os_version: str
    kernel: str
    arch: str
    agent_version: str
    agent_sha256: str = ""
    console_enabled: bool
    console_user: str = ""
    status: str
    status_changed_at: datetime | None = None
    status_duration_sec: int | None = None
    last_error: str
    uptime_sec: int | None = None
    last_seen_at: datetime | None
    last_sbom_at: datetime | None


class HostCreateOut(HostOut):
    enrollment_token: str | None = None
    enrollment_expires_at: datetime | None = None
    install_command: str | None = None
    ca_enabled: bool = False


class EnrollmentTokenCreateRequest(BaseModel):
    connection_mode: Literal["direct", "reverse"] | None = None
    proxy_url: str | None = Field(default=None, max_length=512)
    clear_proxy_url: bool = False
    listen_addr: str = ""
    allowed_ips: list[str] = Field(default_factory=list)
    console_user: str = ""
    ttl_hours: int | None = Field(default=None, ge=1, le=168)

    @model_validator(mode="after")
    def _validate_proxy(self) -> EnrollmentTokenCreateRequest:
        if self.proxy_url is not None:
            self.proxy_url = validate_proxy_url(self.proxy_url)
        return self


class EnrollmentTokenOut(BaseModel):
    host_id: str
    connection_mode: str = "direct"
    proxy_configured: bool = False
    enrollment_token: str
    expires_at: datetime
    install_command: str
    ca_enabled: bool


class EnrollBundleRequest(BaseModel):
    hostname: str = ""
    ips: list[str] = Field(default_factory=list)


class SignalRequest(BaseModel):
    signal: str = Field(pattern="^(SIGTERM|SIGKILL|SIGHUP|SIGINT|SIGUSR1|SIGUSR2)$")


def _validate_username(raw: str) -> str:
    val = raw.strip()
    if len(val) < 2 or len(val) > 64:
        raise ValueError("username must be between 2 and 64 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val):
        raise ValueError("username must not contain whitespace or control characters")
    return val


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=6, max_length=128)
    role: Literal["admin", "operator", "viewer"] = "viewer"
    is_active: bool = True

    @model_validator(mode="after")
    def _clean_username(self) -> UserCreate:
        self.username = _validate_username(self.username)
        return self


class UserUpdate(BaseModel):
    username: str | None = Field(default=None, min_length=2, max_length=64)
    role: Literal["admin", "operator", "viewer"] | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def _clean_username(self) -> UserUpdate:
        if self.username is not None:
            self.username = _validate_username(self.username)
        return self


class SelfUsernameChangeRequest(BaseModel):
    new_username: str = Field(min_length=2, max_length=64)
    current_password: str = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def _clean_username(self) -> SelfUsernameChangeRequest:
        self.new_username = _validate_username(self.new_username)
        return self


class AdminPasswordResetRequest(BaseModel):
    new_password: str = Field(min_length=6, max_length=128)


class SelfPasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=6, max_length=128)


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime


class MetricPointOut(BaseModel):
    collected_at: datetime
    cpu_percent: float
    load1: float
    load5: float
    load15: float
    mem_total_bytes: int
    mem_used_bytes: int
    swap_total_bytes: int
    swap_used_bytes: int
    disk_total_bytes: int
    disk_used_bytes: int
    disk_read_bps: float
    disk_write_bps: float
    net_rx_bps: float
    net_tx_bps: float
    agent_cpu_percent: float | None = None
    agent_mem_rss_bytes: int | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class CAInitRequest(BaseModel):
    common_name: str = Field(default="HostOps Internal CA", min_length=1, max_length=255)
    valid_days: int = Field(default=3650, ge=30, le=7300)
    issue_client: bool = True


class ClientCertIssueRequest(BaseModel):
    common_name: str = Field(default="hostops-server", min_length=1, max_length=255)
    valid_days: int = Field(default=825, ge=7, le=3650)


class AgentCertIssueRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    common_name: str = Field(min_length=1, max_length=255)
    sans: list[str] = Field(default_factory=list)
    host_id: str | None = None
    valid_days: int = Field(default=825, ge=7, le=3650)


class CertificateOut(BaseModel):
    id: str
    kind: str
    name: str
    host_id: str | None
    common_name: str
    sans: list[str]
    serial_number: str
    fingerprint_sha256: str
    is_active: bool
    not_before: datetime
    not_after: datetime
    revoked_at: datetime | None
    last_seen_at: datetime | None = None
    created_at: datetime


class PKIStatusOut(BaseModel):
    ca: CertificateOut | None
    client: CertificateOut | None
    agent_certs: list[CertificateOut]


class GeminiSettingsUpdate(BaseModel):
    api_key: str | None = Field(default=None, max_length=512)
    model: str | None = Field(default=None, max_length=128)


class GeminiSettingsTestRequest(BaseModel):
    api_key: str | None = Field(default=None, max_length=512)
    model: str | None = Field(default=None, max_length=128)


class GeminiSettingsOut(BaseModel):
    configured: bool
    source: str  # db | env | none
    masked_key: str
    model: str
    updated_at: datetime | None = None
    updated_by: str = ""


class AiChatSessionCreate(BaseModel):
    title: str | None = Field(default=None, max_length=120)
    tab: Literal["resources", "sbom", "processes", "network", "docker", "proxmox", "ceph", "hardware_storage", "logs", "console"] = "resources"


class AiChatSessionUpdate(BaseModel):
    title: str = Field(min_length=1, max_length=120)


class AiChatSessionOut(BaseModel):
    id: str
    title: str
    last_tab: str
    message_count: int = 0
    created_at: datetime
    updated_at: datetime


class AiChatRequest(BaseModel):
    tab: Literal["resources", "sbom", "processes", "network", "docker", "proxmox", "ceph", "hardware_storage", "logs", "console"]
    message: str = Field(min_length=1, max_length=8000)
    include_context: bool = True
    client_context: dict[str, Any] = Field(default_factory=dict)
    stream: bool = True
    session_id: str | None = Field(default=None, max_length=64)


class AiChatMessageOut(BaseModel):
    id: int
    session_id: str | None = None
    tab: str
    role: str
    content: str
    context_summary: str
    created_at: datetime


class AiConsoleToolResult(BaseModel):
    action_id: str = Field(min_length=1, max_length=64)
    decision: Literal["approved", "denied", "aborted"]
    approval_type: Literal["manual", "auto"] = "manual"
    executed_command: str | None = Field(default=None, max_length=4000)
    status: Literal["completed", "timeout", "disconnected", "denied", "aborted", "error"] = "completed"
    exit_code: int | None = None
    output: str = Field(default="", max_length=1000000)
    duration_ms: int = Field(default=0, ge=0)
    deny_reason: str = Field(default="", max_length=500)


class AiConsoleStepRequest(BaseModel):
    turn_id: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=64)
    message: str | None = Field(default=None, max_length=8000)
    mode: Literal["always_ask", "turbo"] = "always_ask"
    include_context: bool = True
    client_context: dict[str, Any] = Field(default_factory=dict)
    tool_results: list[AiConsoleToolResult] = Field(default_factory=list)


class AiConsoleActionOut(BaseModel):
    action_id: str
    tool: Literal["run_console_command", "read_console_output", "send_console_control"]
    command: str = ""
    control_key: str = ""
    lines: int = 80
    reason: str = ""
    timeout_sec: int = 30
    model_risk_level: Literal["safe", "caution", "destructive"] = "caution"
    risk_level: Literal["safe", "caution", "destructive"] = "caution"
    risk_reasons: list[str] = Field(default_factory=list)


class AiConsoleStepResponse(BaseModel):
    turn_id: str
    session_id: str | None = None
    session_title: str = ""
    status: Literal["awaiting_actions", "completed", "max_steps_reached", "aborted"]
    mode: Literal["always_ask", "turbo"]
    model: str
    context_summary: str
    step: int
    max_steps: int
    assistant_text: str = ""
    actions: list[AiConsoleActionOut] = Field(default_factory=list)
    user_message_id: int | None = None
    model_message_id: int | None = None


class AiConsoleAbortRequest(BaseModel):
    turn_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="Stopped by admin", max_length=300)


class AgentBinaryInfoOut(BaseModel):
    exists: bool
    arch: str = "amd64"
    label: str = ""
    filename: str = "hostops-agent-linux-amd64"
    version: str = ""
    sha256: str = ""
    size_bytes: int = 0
    modified_at: datetime | None = None


class AgentBinaryBuildRequest(BaseModel):
    arches: list[Literal["amd64", "arm64", "arm"]] = Field(
        default_factory=lambda: ["amd64", "arm64", "arm"],
        min_length=1,
    )
    version: str = Field(default="0.1.0", pattern=r"^[0-9A-Za-z._+-]{1,64}$")


class AgentBinaryBuildResultOut(BaseModel):
    version: str
    built: list[AgentBinaryInfoOut]


def _validate_clean_list(values: list[str] | None, field_name: str) -> list[str] | None:
    if values is None:
        return None
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        val = item.strip()
        if any(ch in val for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"{field_name} contains invalid control characters")
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


class AgentConfigOverride(BaseModel):
    console_enabled: bool | None = None
    console_user: str | None = Field(default=None, max_length=64)
    console_allowed_users: list[str] | None = None
    console_shell: str | None = Field(default=None, max_length=256)
    console_idle_timeout_minutes: int | None = Field(default=None, ge=1, le=1440)
    console_max_sessions: int | None = Field(default=None, ge=1, le=64)
    proxy_url: str | None = Field(default=None, max_length=512)
    clear_proxy_url: bool = False
    server_url: str | None = Field(default=None, max_length=512)
    server_tls_verify: bool | None = None
    reconnect_initial_sec: int | None = Field(default=None, ge=1, le=3600)
    reconnect_max_sec: int | None = Field(default=None, ge=1, le=3600)
    sbom_scan_paths: list[str] | None = None
    sbom_max_depth: int | None = Field(default=None, ge=1, le=32)
    sbom_include_docker: bool | None = None
    sbom_docker_scan_paths: list[str] | None = None
    sbom_docker_max_containers: int | None = Field(default=None, ge=1, le=128)
    logs_enable_journald: bool | None = None
    logs_allowed_paths: list[str] | None = None
    file_audit_enabled: bool | None = None
    file_audit_watch_paths: list[str] | None = None
    file_audit_watch_docker: bool | None = None
    allowed_ips: list[str] | None = None

    @model_validator(mode="after")
    def _validate_fields(self) -> AgentConfigOverride:
        if self.proxy_url is not None:
            self.proxy_url = validate_proxy_url(self.proxy_url)
        if self.server_url is not None:
            val = self.server_url.strip()
            if not val:
                raise ValueError("server_url must not be empty")
            if any(ch in val for ch in ("\r", "\n", "\x00")):
                raise ValueError("server_url contains invalid control characters")
            parsed = urlparse(val)
            if parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
                raise ValueError("server_url scheme must be http, https, ws, or wss")
            if not parsed.hostname:
                raise ValueError("server_url must include a host")
            self.server_url = val.rstrip("/")
        if self.console_user is not None:
            if any(ch in self.console_user for ch in ("\r", "\n", "\x00")):
                raise ValueError("console_user contains invalid control characters")
            self.console_user = self.console_user.strip()
        if self.console_shell is not None:
            if any(ch in self.console_shell for ch in ("\r", "\n", "\x00")):
                raise ValueError("console_shell contains invalid control characters")
            self.console_shell = self.console_shell.strip()
            if not self.console_shell:
                raise ValueError("console_shell must not be empty")
        self.console_allowed_users = _validate_clean_list(self.console_allowed_users, "console_allowed_users")
        self.sbom_scan_paths = _validate_clean_list(self.sbom_scan_paths, "sbom_scan_paths")
        self.sbom_docker_scan_paths = _validate_clean_list(self.sbom_docker_scan_paths, "sbom_docker_scan_paths")
        self.logs_allowed_paths = _validate_clean_list(self.logs_allowed_paths, "logs_allowed_paths")
        self.file_audit_watch_paths = _validate_clean_list(self.file_audit_watch_paths, "file_audit_watch_paths")
        if self.allowed_ips is not None:
            cleaned_ips = _validate_clean_list(self.allowed_ips, "allowed_ips")
            if not cleaned_ips:
                raise ValueError("allowed_ips must not be empty")
            self.allowed_ips = cleaned_ips
        return self

    def has_overrides(self) -> bool:
        if self.clear_proxy_url:
            return True
        return any(
            getattr(self, name) is not None
            for name in (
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
                "file_audit_enabled",
                "file_audit_watch_paths",
                "file_audit_watch_docker",
                "allowed_ips",
            )
        )


class BulkAgentUpdateRequest(BaseModel):
    scope: Literal["selected", "outdated", "all"] = "selected"
    host_ids: list[str] = Field(default_factory=list)
    force: bool = False
    concurrency: int = Field(default=3, ge=1, le=20)
    skip_binary: bool = False
    sync_host_config: bool = False
    config_override: AgentConfigOverride | None = None

    @model_validator(mode="after")
    def _validate_config_mode(self) -> BulkAgentUpdateRequest:
        has_cfg = bool(self.sync_host_config or (self.config_override is not None and self.config_override.has_overrides()))
        if self.skip_binary and not has_cfg:
            raise ValueError("sync_host_config or config_override is required when skip_binary is true")
        if self.skip_binary and self.scope == "outdated":
            raise ValueError("scope='outdated' cannot be combined with skip_binary=true; use 'selected' or 'all'")
        return self


class AgentUpdateHostResultOut(BaseModel):
    id: int
    host_id: str
    host_name: str
    status: str
    previous_version: str
    new_version: str
    previous_sha256: str
    new_sha256: str
    message: str
    started_at: datetime | None = None
    finished_at: datetime | None = None


class AgentUpdateJobOut(BaseModel):
    id: str
    created_by: str
    status: str
    target_version: str
    target_sha256: str
    target_arch: str
    force: bool
    apply_config: bool = False
    skip_binary: bool = False
    concurrency: int
    total_count: int
    success_count: int
    failed_count: int
    skipped_count: int
    created_at: datetime
    finished_at: datetime | None = None
    results: list[AgentUpdateHostResultOut] = Field(default_factory=list)


class WebsiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=512)
    host_id: str | None = None
    method: Literal["GET", "HEAD"] = "GET"
    expected_status: str = Field(default="200-399", max_length=64)
    expected_keyword: str = Field(default="", max_length=256)
    check_interval_sec: int = Field(default=60, ge=15, le=3600)
    timeout_sec: int = Field(default=10, ge=2, le=30)
    follow_redirects: bool = True
    tls_verify: bool = True
    tls_warn_days: int = Field(default=30, ge=1, le=365)
    tls_critical_days: int = Field(default=14, ge=0, le=365)
    basic_auth_username: str = Field(default="", max_length=256)
    basic_auth_password: str = Field(default="", max_length=512)
    middleware_patterns: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    notes: str = Field(default="", max_length=2000)
    is_enabled: bool = True

    @model_validator(mode="after")
    def _validate_thresholds(self) -> WebsiteCreate:
        if self.tls_critical_days > self.tls_warn_days:
            raise ValueError("tls_critical_days must be less than or equal to tls_warn_days")
        user = self.basic_auth_username.strip()
        if ":" in user:
            raise ValueError("basic_auth_username must not contain ':'")
        if self.basic_auth_password and not user:
            raise ValueError("basic_auth_username is required when basic_auth_password is set")
        return self


class WebsiteUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    url: str | None = Field(default=None, min_length=1, max_length=512)
    host_id: str | None = None
    method: Literal["GET", "HEAD"] | None = None
    expected_status: str | None = Field(default=None, max_length=64)
    expected_keyword: str | None = Field(default=None, max_length=256)
    check_interval_sec: int | None = Field(default=None, ge=15, le=3600)
    timeout_sec: int | None = Field(default=None, ge=2, le=30)
    follow_redirects: bool | None = None
    tls_verify: bool | None = None
    tls_warn_days: int | None = Field(default=None, ge=1, le=365)
    tls_critical_days: int | None = Field(default=None, ge=0, le=365)
    basic_auth_username: str | None = Field(default=None, max_length=256)
    basic_auth_password: str | None = Field(default=None, max_length=512)
    clear_basic_auth: bool = False
    middleware_patterns: list[str] | None = None
    tags: list[str] | None = None
    notes: str | None = Field(default=None, max_length=2000)
    is_enabled: bool | None = None


class WebsiteHostMetricsSummary(BaseModel):
    id: str
    name: str
    hostname: str = ""
    status: str = "pending"
    os_name: str = ""
    os_version: str = ""
    cpu_percent: float | None = None
    mem_percent: float | None = None
    disk_percent: float | None = None
    load1: float | None = None
    last_seen_at: datetime | None = None
    last_sbom_at: datetime | None = None


class WebsiteVulnBriefOut(BaseModel):
    id: str
    severity: str
    cvss_score: float | None = None
    summary: str = ""
    fixed_version: str = ""
    aliases: list[str] = Field(default_factory=list)


class WebsiteMiddlewareComponentOut(BaseModel):
    component_id: int
    name: str
    version: str
    pkg_type: str
    ecosystem: str = ""
    category: str
    purl: str = ""
    location: str = ""
    matched_by: str = "catalog"  # catalog | header | custom
    header_version_mismatch: bool = False
    vulnerabilities: list[WebsiteVulnBriefOut] = Field(default_factory=list)


class WebsiteMiddlewarePillOut(BaseModel):
    name: str
    version: str
    category: str
    pkg_type: str
    vuln_count: int = 0
    max_severity: str = "NONE"
    matched_by: str = "catalog"
    header_version_mismatch: bool = False


class WebsiteMiddlewareSummary(BaseModel):
    detected_server: str = ""
    detected_powered_by: str = ""
    total_matched: int = 0
    top_components: list[WebsiteMiddlewarePillOut] = Field(default_factory=list)
    vuln_counts: dict[str, int] = Field(default_factory=dict)
    sbom_collected_at: datetime | None = None


class WebsiteTlsSummary(BaseModel):
    status: str = "unknown"
    verified: bool | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    subject_cn: str = ""
    issuer: str = ""
    sans: list[str] = Field(default_factory=list)
    serial: str = ""
    fingerprint_sha256: str = ""
    protocol: str = ""
    cipher: str = ""
    error: str = ""


class WebsiteOut(BaseModel):
    id: str
    name: str
    url: str
    host_id: str | None = None
    method: str
    expected_status: str
    expected_keyword: str
    check_interval_sec: int
    timeout_sec: int
    follow_redirects: bool
    tls_verify: bool
    tls_warn_days: int
    tls_critical_days: int
    basic_auth_username: str = ""
    basic_auth_configured: bool = False
    basic_auth_has_password: bool = False
    middleware_patterns: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    notes: str = ""
    is_enabled: bool

    status: str
    last_http_status: int | None = None
    last_response_time_ms: float | None = None
    last_final_url: str = ""
    last_resolved_ip: str = ""
    last_server_header: str = ""
    last_powered_by: str = ""
    last_error: str = ""
    last_checked_at: datetime | None = None
    uptime_24h_percent: float | None = None
    checks_24h_count: int = 0

    tls: WebsiteTlsSummary
    host: WebsiteHostMetricsSummary | None = None
    middleware: WebsiteMiddlewareSummary

    created_at: datetime
    updated_at: datetime


class WebsiteListSummary(BaseModel):
    total: int = 0
    up: int = 0
    degraded: int = 0
    down: int = 0
    pending: int = 0
    paused: int = 0
    tls_expiring: int = 0
    tls_expired_or_invalid: int = 0
    middleware_crit_high_cves: int = 0
    linked_hosts_total: int = 0
    linked_hosts_online: int = 0
    avg_response_time_ms: float | None = None


class WebsiteListResponse(BaseModel):
    summary: WebsiteListSummary
    items: list[WebsiteOut]


class WebsiteCheckSampleOut(BaseModel):
    id: int
    checked_at: datetime
    status: str
    http_status: int | None = None
    response_time_ms: float | None = None
    tls_status: str = "none"
    tls_days_remaining: int | None = None
    resolved_ip: str = ""
    error_message: str = ""


class WebsiteDetailOut(BaseModel):
    website: WebsiteOut
    uptime_7d_percent: float | None = None
    middleware_components: list[WebsiteMiddlewareComponentOut] = Field(default_factory=list)
    recent_checks: list[WebsiteCheckSampleOut] = Field(default_factory=list)
    check_series: list[WebsiteCheckSampleOut] = Field(default_factory=list)
    host_metric_series: list[dict[str, Any]] = Field(default_factory=list)
    range: str = "24h"


class PasskeyRegisterStartRequest(BaseModel):
    name: str = Field(default="", max_length=128)


class PasskeyLoginStartRequest(BaseModel):
    username: str = Field(default="", max_length=64)
    next: str = Field(default="/", max_length=512)


class PasskeyFlowTokenRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class PasskeyVerifyRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    credential: dict[str, Any]


class PasskeyRenameRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)


class PasskeyOut(BaseModel):
    id: str
    user_id: int
    name: str
    transports: list[str] = Field(default_factory=list)
    backup_eligible: bool = False
    backup_state: bool = False
    created_at: datetime
    last_used_at: datetime | None = None


class AsmContactBrief(BaseModel):
    id: str
    name: str
    organization: str = ""
    contact_method: str
    contact_value: str


class AsmContactCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    organization: str = Field(default="", max_length=255)
    contact_method: str = Field(default="email", pattern="^(email|slack|teams|phone|other)$")
    contact_value: str = Field(min_length=1, max_length=255)
    notes: str = Field(default="", max_length=4000)


class AsmContactUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    organization: str | None = Field(default=None, max_length=255)
    contact_method: str | None = Field(default=None, pattern="^(email|slack|teams|phone|other)$")
    contact_value: str | None = Field(default=None, min_length=1, max_length=255)
    notes: str | None = Field(default=None, max_length=4000)


class AsmContactOut(BaseModel):
    id: str
    name: str
    organization: str = ""
    contact_method: str
    contact_value: str
    notes: str = ""
    ip_count: int = 0
    ip_addresses: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class AsmIpAssetCreate(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    label: str = Field(default="", max_length=255)
    contact_id: str | None = Field(default=None, max_length=64)
    notes: str = Field(default="", max_length=4000)


class AsmIpAssetUpdate(BaseModel):
    label: str | None = Field(default=None, max_length=255)
    contact_id: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=4000)


class AsmIpAssetBulkAssignRequest(BaseModel):
    asset_ids: list[str] = Field(min_length=1, max_length=200)
    contact_id: str | None = Field(default=None, max_length=64)


class AsmIpAssetOut(BaseModel):
    id: str
    ip_address: str
    label: str = ""
    contact_id: str | None = None
    contact: AsmContactBrief | None = None
    notes: str = ""
    latest_scan_id: str | None = None
    latest_scan_at: datetime | None = None
    open_ticket_count: int = 0
    created_at: datetime
    updated_at: datetime


class AsmScannerCandidateOut(BaseModel):
    id: str
    name: str
    hostname: str = ""
    ip: str = ""
    status: str
    connection_mode: str = "direct"
    tunnel_connected: bool = False
    is_default: bool = False


class AsmScannerInfoOut(BaseModel):
    default_scanner: AsmScannerCandidateOut | None = None
    configured_target: str
    scanners: list[AsmScannerCandidateOut] = Field(default_factory=list)


class AsmScanCreateRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    port_specs: list[str] = Field(min_length=1, max_length=30)
    scanner_host_id: str | None = Field(default=None, max_length=64)
    timeout_sec: int | None = Field(default=None, ge=1, le=10)
    ticket_id: str | None = Field(default=None, max_length=64)


class AsmScanRunOut(BaseModel):
    id: str
    ip_asset_id: str | None = None
    ip_address: str
    scanner_host_id: str = ""
    scanner_host_name: str = ""
    scanner_ip: str = ""
    port_specs: list[str] = Field(default_factory=list)
    status: str
    results: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str = ""
    duration_ms: int | None = None
    created_by: str = ""
    scanned_at: datetime


class AsmTemplateCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    category: str = Field(default="general", max_length=32)
    subject_template: str = Field(default="", max_length=255)
    body_template: str = Field(min_length=1, max_length=20000)
    is_default: bool = False


class AsmTemplateUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    category: str | None = Field(default=None, max_length=32)
    subject_template: str | None = Field(default=None, max_length=255)
    body_template: str | None = Field(default=None, min_length=1, max_length=20000)
    is_default: bool | None = None


class AsmTemplateOut(BaseModel):
    id: str
    name: str
    category: str = "general"
    subject_template: str = ""
    body_template: str
    is_default: bool = False
    created_at: datetime
    updated_at: datetime


class AsmTemplateRenderRequest(BaseModel):
    template_id: str | None = Field(default=None, max_length=64)
    subject_template: str | None = Field(default=None, max_length=255)
    body_template: str | None = Field(default=None, max_length=20000)
    ticket_id: str | None = Field(default=None, max_length=64)
    ip_address: str | None = Field(default=None, max_length=64)
    contact_id: str | None = Field(default=None, max_length=64)
    scan_id: str | None = Field(default=None, max_length=64)
    finding_summary: str | None = Field(default=None, max_length=8000)
    asm_portal_ref: str | None = Field(default=None, max_length=128)
    severity: str | None = Field(default=None, max_length=16)


class AsmTemplateRenderOut(BaseModel):
    subject: str
    body: str
    context: dict[str, str] = Field(default_factory=dict)


class AsmTicketNoteCreate(BaseModel):
    note_type: str = Field(default="reply", pattern="^(reply|memo)$")
    content: str = Field(min_length=1, max_length=10000)
    update_status_replied: bool = False


class AsmTicketNoteOut(BaseModel):
    id: int
    ticket_id: str
    note_type: str
    content: str
    author: str = ""
    created_at: datetime


class AsmTicketCreate(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    title: str = Field(min_length=1, max_length=255)
    asm_portal_ref: str = Field(default="", max_length=128)
    finding_summary: str = Field(default="", max_length=8000)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low|info)$")
    contact_id: str | None = Field(default=None, max_length=64)
    latest_scan_id: str | None = Field(default=None, max_length=64)
    status: str = Field(default="investigating", pattern="^(investigating|notified|replied|resolved)$")
    initial_note: str = Field(default="", max_length=4000)


class AsmTicketUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=255)
    asm_portal_ref: str | None = Field(default=None, max_length=128)
    finding_summary: str | None = Field(default=None, max_length=8000)
    severity: str | None = Field(default=None, pattern="^(critical|high|medium|low|info)$")
    contact_id: str | None = Field(default=None, max_length=64)
    latest_scan_id: str | None = Field(default=None, max_length=64)
    last_template_id: str | None = Field(default=None, max_length=64)
    draft_subject: str | None = Field(default=None, max_length=255)
    draft_body: str | None = Field(default=None, max_length=20000)


class AsmTicketStatusUpdate(BaseModel):
    status: str = Field(pattern="^(investigating|notified|replied|resolved)$")
    note_content: str = Field(default="", max_length=10000)
    note_type: str = Field(default="status_change", pattern="^(reply|memo|status_change)$")


class AsmTicketOut(BaseModel):
    id: str
    ticket_key: str
    ip_asset_id: str | None = None
    ip_address: str
    ip_label: str = ""
    contact_id: str | None = None
    contact: AsmContactBrief | None = None
    latest_scan_id: str | None = None
    title: str
    asm_portal_ref: str = ""
    finding_summary: str = ""
    severity: str
    status: str
    status_label: str
    last_template_id: str | None = None
    draft_subject: str = ""
    draft_body: str = ""
    notified_at: datetime | None = None
    replied_at: datetime | None = None
    resolved_at: datetime | None = None
    note_count: int = 0
    created_by: str = ""
    created_at: datetime
    updated_at: datetime


class AsmTicketDetailOut(AsmTicketOut):
    latest_scan: AsmScanRunOut | None = None
    notes: list[AsmTicketNoteOut] = Field(default_factory=list)


class AsmTicketSummaryCounts(BaseModel):
    total: int = 0
    investigating: int = 0
    notified: int = 0
    replied: int = 0
    resolved: int = 0


class AsmTicketListResponse(BaseModel):
    summary: AsmTicketSummaryCounts
    items: list[AsmTicketOut]


class TrafficRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    enabled: bool = True
    chain: Literal["FORWARD", "OUTPUT", "BOTH"] = "BOTH"
    src_ips: list[str] = Field(default_factory=list)
    dst_ips: list[str] = Field(default_factory=list)
    exclude_src_ips: list[str] = Field(default_factory=list)
    exclude_dst_ips: list[str] = Field(default_factory=list)
    bidirectional: bool = False
    direction: Literal["src", "dst", "both"] | None = None
    ip_address: str = Field(default="", max_length=64)
    protocol: Literal["all", "tcp", "udp", "icmp", "icmpv6"] = "all"
    src_port: str = Field(default="", max_length=32)
    dst_port: str = Field(default="", max_length=32)
    track_mode: Literal["new_only", "all_packets"] = "new_only"
    rate_limit_per_sec: int = Field(default=10, ge=1, le=1000)
    rate_limit_burst: int = Field(default=20, ge=1, le=5000)
    notes: str = Field(default="", max_length=2000)


class TrafficRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    enabled: bool | None = None
    chain: Literal["FORWARD", "OUTPUT", "BOTH"] | None = None
    src_ips: list[str] | None = None
    dst_ips: list[str] | None = None
    exclude_src_ips: list[str] | None = None
    exclude_dst_ips: list[str] | None = None
    bidirectional: bool | None = None
    direction: Literal["src", "dst", "both"] | None = None
    ip_address: str | None = Field(default=None, max_length=64)
    protocol: Literal["all", "tcp", "udp", "icmp", "icmpv6"] | None = None
    src_port: str | None = Field(default=None, max_length=32)
    dst_port: str | None = Field(default=None, max_length=32)
    track_mode: Literal["new_only", "all_packets"] | None = None
    rate_limit_per_sec: int | None = Field(default=None, ge=1, le=1000)
    rate_limit_burst: int | None = Field(default=None, ge=1, le=5000)
    notes: str | None = Field(default=None, max_length=2000)


class TrafficRuleOut(BaseModel):
    id: str
    host_id: str
    name: str
    enabled: bool
    chain: str
    src_ips: list[str] = Field(default_factory=list)
    dst_ips: list[str] = Field(default_factory=list)
    exclude_src_ips: list[str] = Field(default_factory=list)
    exclude_dst_ips: list[str] = Field(default_factory=list)
    bidirectional: bool = False
    direction: str
    ip_address: str
    ip_version: int
    protocol: str
    src_port: str
    dst_port: str
    track_mode: str
    rate_limit_per_sec: int
    rate_limit_burst: int
    notes: str
    sync_status: str
    sync_error: str
    last_synced_at: datetime | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime


class TrafficStateOut(BaseModel):
    host_id: str
    last_seq: int = 0
    agent_rules_hash: str = ""
    expected_rules_hash: str = ""
    last_collected_at: datetime | None = None
    last_synced_at: datetime | None = None
    last_error: str = ""
    agent_supported: bool = True
    agent_status: dict[str, Any] | None = None


class TrafficRuleListOut(BaseModel):
    rules: list[TrafficRuleOut]
    state: TrafficStateOut


class TrafficLogEntryOut(BaseModel):
    id: int
    host_id: str
    rule_id: str
    rule_name: str
    agent_seq: int
    observed_at: datetime
    chain: str
    in_iface: str
    out_iface: str
    src_ip: str
    dst_ip: str
    proto: str
    src_port: int | None = None
    dst_port: int | None = None
    length: int | None = None
    tcp_flags: str
    raw_line: str


class TrafficLogListOut(BaseModel):
    total: int
    items: list[TrafficLogEntryOut]


class TrafficCollectOut(BaseModel):
    inserted: int
    last_seq: int
    resynced: bool = False
    error: str = ""


class DiscordBotCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    bot_type: str = Field(default="bot", pattern="^(bot|webhook|secota_webhook)$")
    bot_token: str = ""
    default_channel_id: str = ""
    webhook_url: str = ""
    username_override: str = Field(default="", max_length=80)
    description: str = ""
    is_enabled: bool = True


class DiscordBotUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    bot_type: str | None = Field(default=None, pattern="^(bot|webhook|secota_webhook)$")
    bot_token: str | None = None
    default_channel_id: str | None = None
    webhook_url: str | None = None
    username_override: str | None = Field(default=None, max_length=80)
    description: str | None = None
    is_enabled: bool | None = None


class DiscordBotOut(BaseModel):
    id: str
    name: str
    bot_type: str
    masked_secret: str = ""
    default_channel_id: str = ""
    username_override: str = ""
    description: str = ""
    is_enabled: bool
    rule_count: int = 0
    last_test_at: datetime | None = None
    last_test_ok: bool | None = None
    last_error: str = ""
    created_by: str = ""
    created_at: datetime
    updated_at: datetime


class DiscordBotTestRequest(BaseModel):
    channel_id: str = ""


class DiscordBotTestOut(BaseModel):
    ok: bool
    http_status: int | None = None
    error: str = ""


class HostNotificationRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    bot_id: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    events: list[str] = Field(min_length=1)
    channel_id_override: str = ""
    traffic_rule_ids: list[str] = Field(default_factory=list)
    cooldown_sec: int = Field(default=60, ge=0, le=86400)
    mention: str = Field(default="", max_length=128)


class HostNotificationRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    bot_id: str | None = Field(default=None, min_length=1, max_length=64)
    enabled: bool | None = None
    events: list[str] | None = None
    channel_id_override: str | None = None
    traffic_rule_ids: list[str] | None = None
    cooldown_sec: int | None = Field(default=None, ge=0, le=86400)
    mention: str | None = Field(default=None, max_length=128)


class HostNotificationRuleOut(BaseModel):
    id: str
    host_id: str
    bot_id: str
    bot_name: str
    bot_type: str
    bot_enabled: bool
    effective_channel_id: str = ""
    name: str
    enabled: bool
    events: list[str]
    channel_id_override: str = ""
    traffic_rule_ids: list[str]
    cooldown_sec: int
    mention: str = ""
    last_notified_at: datetime | None = None
    last_error: str = ""
    created_by: str = ""
    created_at: datetime
    updated_at: datetime


class NotificationDeliveryLogOut(BaseModel):
    id: int
    host_id: str | None = None
    host_name: str = ""
    bot_id: str | None = None
    bot_name: str = ""
    rule_id: str | None = None
    event_type: str
    severity: str
    title: str
    summary: str = ""
    status: str
    http_status: int | None = None
    error_message: str = ""
    created_at: datetime


class HostNotificationOverviewOut(BaseModel):
    rules: list[HostNotificationRuleOut]
    bots: list[DiscordBotOut]
    logs: list[NotificationDeliveryLogOut]


class OsUpdateGlobalSettingsOut(BaseModel):
    enabled: bool = True
    interval_hours: int = 12
    window_start_jst: str = ""
    window_end_jst: str = ""
    concurrency: int = 3
    in_maintenance_window: bool = True
    updated_at: datetime | None = None
    updated_by: str = ""


class OsUpdateGlobalSettingsUpdate(BaseModel):
    enabled: bool = True
    interval_hours: int = Field(default=12, ge=1, le=168)
    window_start_jst: str = ""
    window_end_jst: str = ""
    concurrency: int = Field(default=3, ge=1, le=10)


class OsUpdatePackageOut(BaseModel):
    name: str
    current_version: str = ""
    candidate_version: str = ""
    arch: str = ""
    repository: str = ""
    is_security: bool = False


class HostOsUpdatePolicyUpdate(BaseModel):
    check_enabled: bool = True
    auto_apply_mode: Literal["check_only", "security", "all"] = "check_only"
    auto_reboot: bool = False
    exclude_packages: list[str] = Field(default_factory=list)


class HostOsUpdateApplyRequest(BaseModel):
    mode: Literal["security", "all"] = "security"


class HostOsUpdateRebootRequest(BaseModel):
    delay_sec: int = Field(default=15, ge=5, le=120)
    reason: str = Field(default="Manual reboot from HostOps UI", max_length=120)


class HostOsUpdateRunOut(BaseModel):
    id: str
    host_id: str
    trigger: str
    triggered_by: str = ""
    action: str
    mode: str
    agent_job_id: str = ""
    status: str
    upgraded_count: int = 0
    upgraded_packages: list[str] = Field(default_factory=list)
    reboot_required: bool = False
    reboot_triggered: bool = False
    output_tail: str = ""
    error_message: str = ""
    started_at: datetime
    finished_at: datetime | None = None


class HostOsUpdateDetailOut(BaseModel):
    host_id: str
    check_enabled: bool = True
    auto_apply_mode: Literal["check_only", "security", "all"] = "check_only"
    auto_reboot: bool = False
    exclude_packages: list[str] = Field(default_factory=list)

    package_manager: str = ""
    supported: bool = True
    total_updates: int = 0
    security_updates: int = 0
    reboot_required: bool = False
    reboot_packages: list[str] = Field(default_factory=list)
    packages: list[OsUpdatePackageOut] = Field(default_factory=list)

    last_checked_at: datetime | None = None
    last_check_status: str = ""
    last_check_error: str = ""
    last_applied_at: datetime | None = None
    last_auto_reboot_at: datetime | None = None
    active_run_id: str = ""

    runs: list[HostOsUpdateRunOut] = Field(default_factory=list)
    global_settings: OsUpdateGlobalSettingsOut
    in_maintenance_window: bool = True
