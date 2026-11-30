from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_SECRET_KEY = "dev-insecure-change-me-in-production-hostops"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="HOSTOPS_",
        extra="ignore",
    )

    host: str = "127.0.0.1"
    port: int = 8094
    secret_key: str = DEFAULT_SECRET_KEY
    admin_username: str = "admin"
    admin_password: str = "changeme-admin-pass"
    db_path: str = "data/hostops.db"
    traffic_log_db_path: str = "data/traffic_logs.db"
    traffic_log_retention_days: int = 14
    traffic_poll_interval_sec: int = 30
    traffic_max_rules_per_host: int = 50
    notification_log_retention_days: int = 30
    secota_webhook_allowed_hosts: str = ""
    sbom_dir: str = "data/sboms"
    pki_dir: str = "data/pki"
    telemetry_interval_sec: int = 15
    sbom_interval_hours: int = 6
    sbom_snapshot_retention_count: int = 5
    metric_retention_days: int = 7
    osv_enabled: bool = True
    poller_enabled: bool = True
    session_ttl_hours: int = 24
    cookie_secure: bool = False
    trusted_proxies: str = "127.0.0.1,::1"
    login_rate_limit_max_failures: int = 10
    login_rate_limit_window_sec: int = 60
    public_url: str = ""
    enrollment_hosts: str = ""
    enrollment_token_ttl_hours: int = 24
    default_allowed_ips: str = ""
    agent_bin_dir: str = "dist"
    agent_src_dir: str = "agent"
    agent_build_timeout_sec: int = 180
    agent_update_concurrency: int = 3
    agent_update_verify_timeout_sec: int = 45
    agent_update_restart_wait_sec: float = 3.0
    agent_update_poll_interval_sec: float = 2.0
    gemini_api_key: str = ""
    gemini_model: str = "gemini-4-hydrogen"
    gemini_api_base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    ai_console_max_steps: int = 20
    website_poller_enabled: bool = True
    website_default_interval_sec: int = 60
    website_default_timeout_sec: int = 10
    website_tls_warn_days: int = 30
    website_tls_critical_days: int = 14
    website_check_retention_days: int = 14
    ssh_console_host: str = ""
    ssh_console_user: str = "ubuntu"
    passkey_callback_url: str = ""
    passkey_rp_id: str = ""
    passkey_rp_name: str = "HostOps"
    passkey_challenge_ttl_sec: int = 300
    passkey_ticket_ttl_sec: int = 60
    passkey_allowed_return_hosts: str = "localhost,127.0.0.1"
    asm_scanner_host: str = ""
    asm_scan_timeout_sec: int = 5
    asm_scan_max_ports: int = 30
    redis_enabled: bool = True
    redis_url: str = "redis://127.0.0.1:6379/0"
    redis_key_prefix: str = "hostops"
    redis_socket_timeout_sec: float = 2.0
    redis_connect_timeout_sec: float = 2.0
    timeseries_backend: str = "redis"  # "sqlite" | "dual" | "redis"

    @property
    def effective_timeseries_backend(self) -> str:
        if not self.redis_enabled:
            return "sqlite"
        val = (self.timeseries_backend or "redis").strip().lower()
        if val in ("sqlite", "dual", "redis"):
            return val
        return "redis"

    @property
    def use_redis_for_state(self) -> bool:
        return bool(self.redis_enabled)

    @property
    def db_url(self) -> str:
        path = Path(self.db_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{path}"

    @property
    def traffic_log_db_url(self) -> str:
        path = Path(self.traffic_log_db_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{path}"

    @property
    def sbom_path(self) -> Path:
        path = Path(self.sbom_dir)
        if not path.is_absolute():
            path = Path.cwd() / path
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def pki_path(self) -> Path:
        path = Path(self.pki_dir)
        if not path.is_absolute():
            path = Path.cwd() / path
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def agent_bin_path(self) -> Path:
        path = Path(self.agent_bin_dir)
        if not path.is_absolute():
            path = Path.cwd() / path
        return path

    @property
    def agent_src_path(self) -> Path:
        path = Path(self.agent_src_dir)
        if not path.is_absolute():
            path = Path.cwd() / path
        return path


settings = Settings()
