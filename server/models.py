from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.database import Base, TrafficLogBase


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    passkeys: Mapped[list[UserPasskey]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


host_group_memberships = Table(
    "host_group_memberships",
    Base.metadata,
    Column(
        "host_id",
        String(64),
        ForeignKey("hosts.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "group_id",
        String(64),
        ForeignKey("host_groups.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Index("ix_host_group_memberships_group_id", "group_id"),
)


class HostGroup(Base):
    __tablename__ = "host_groups"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    hosts: Mapped[list[Host]] = relationship(
        "Host",
        secondary=host_group_memberships,
        back_populates="groups",
        order_by="Host.name.asc()",
    )


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    machine_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    connection_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="direct")
    endpoint_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    api_token_enc: Mapped[str] = mapped_column(Text, nullable=False)
    proxy_url_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_connected_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tls_verify: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    tls_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    poll_interval_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    tags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    os_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    os_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    kernel: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    arch: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    agent_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    console_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    console_user: Mapped[str] = mapped_column(String(64), nullable=False, default="")

    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    uptime_sec: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_sbom_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    metrics: Mapped[list[MetricSample]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    sbom_snapshots: Mapped[list[SbomSnapshot]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[list[HostVulnerability]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    enrollment_tokens: Mapped[list[HostEnrollmentToken]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    websites: Mapped[list[WebsiteMonitor]] = relationship(
        back_populates="host", passive_deletes=True
    )
    groups: Mapped[list[HostGroup]] = relationship(
        "HostGroup",
        secondary=host_group_memberships,
        back_populates="hosts",
        order_by="HostGroup.is_system.asc(), HostGroup.name.asc()",
    )
    traffic_rules: Mapped[list[HostTrafficRule]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        order_by="HostTrafficRule.created_at.asc()",
    )
    traffic_state: Mapped[HostTrafficState | None] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        uselist=False,
    )
    notification_rules: Mapped[list[HostNotificationRule]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        order_by="HostNotificationRule.created_at.asc()",
    )
    notification_state: Mapped[HostNotificationState | None] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        uselist=False,
    )
    os_update_state: Mapped[HostOsUpdateState | None] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        uselist=False,
    )
    os_update_runs: Mapped[list[HostOsUpdateRun]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        order_by="HostOsUpdateRun.started_at.desc()",
    )

    def set_status(self, new_status: str, *, changed_at: datetime | None = None) -> bool:
        """Update host status and record transition timestamp only on state change."""
        ts = changed_at or utcnow()
        if self.status != new_status:
            self.status = new_status
            self.status_changed_at = ts if new_status in ("online", "offline") else None
            return True
        if new_status in ("online", "offline") and self.status_changed_at is None:
            self.status_changed_at = ts
        return False


class MetricSample(Base):
    __tablename__ = "metric_samples"
    __table_args__ = (
        Index("ix_metric_host_time", "host_id", "collected_at"),
        Index("ix_metric_collected_at", "collected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    collected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    cpu_percent: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    load1: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    load5: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    load15: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    mem_total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    mem_used_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    swap_total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    swap_used_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    disk_total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    disk_used_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    disk_read_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    disk_write_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    net_rx_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    net_tx_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    agent_cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    agent_mem_rss_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    extra_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    host: Mapped[Host] = relationship(back_populates="metrics")


class SbomSnapshot(Base):
    __tablename__ = "sbom_snapshots"
    __table_args__ = (
        Index("ix_sbom_host_time", "host_id", "collected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    format: Mapped[str] = mapped_column(String(32), nullable=False, default="cyclonedx")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="agent")
    collected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    component_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_path: Mapped[str] = mapped_column(String(512), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    host: Mapped[Host] = relationship(back_populates="sbom_snapshots")
    components: Mapped[list[SbomComponent]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan"
    )


class SbomComponent(Base):
    __tablename__ = "sbom_components"
    __table_args__ = (
        Index("ix_comp_latest_host", "is_latest", "host_id"),
        Index("ix_comp_latest_host_scope", "is_latest", "host_id", "scope"),
        Index("ix_comp_latest_name", "is_latest", "name"),
        Index("ix_comp_latest_purl", "is_latest", "purl"),
        Index("ix_comp_snapshot", "snapshot_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("sbom_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    purl: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    pkg_type: Mapped[str] = mapped_column(String(32), nullable=False, default="library")
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    license: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    location: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    scope: Mapped[str] = mapped_column(String(16), nullable=False, default="host")
    container_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    container_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    container_image: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    source_name: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    source_version: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    distro_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    distro_version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    os_managed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_latest: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    snapshot: Mapped[SbomSnapshot] = relationship(back_populates="components")
    host_vulns: Mapped[list[HostVulnerability]] = relationship(
        back_populates="component", cascade="all, delete-orphan"
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="UNKNOWN")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    aliases_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    fixed_versions_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    affected_fixed_json: Mapped[dict[str, list[str]]] = mapped_column(JSON, nullable=False, default=dict)
    references_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class HostVulnerability(Base):
    __tablename__ = "host_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("component_id", "vulnerability_id", name="uq_comp_vuln"),
        Index("ix_host_vuln_host", "host_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    component_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("sbom_components.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    fixed_version: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    detected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="vulnerabilities")
    component: Mapped[SbomComponent] = relationship(back_populates="host_vulns")
    vulnerability: Mapped[Vulnerability] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    username: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    host_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    target: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class ManagedCertificate(Base):
    __tablename__ = "managed_certificates"
    __table_args__ = (
        Index("ix_cert_kind_active", "kind", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # ca | client | agent
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    host_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    common_name: Mapped[str] = mapped_column(String(255), nullable=False)
    sans_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    serial_number: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    cert_pem: Mapped[str] = mapped_column(Text, nullable=False)
    key_pem_enc: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    not_before: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    not_after: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host | None] = relationship()


class HostEnrollmentToken(Base):
    __tablename__ = "host_enrollment_tokens"
    __table_args__ = (
        Index("ix_enroll_host_id", "host_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    connection_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="direct")
    server_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    proxy_url_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    listen_addr: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    allowed_ips_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    console_user: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="enrollment_tokens")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")


class AiChatSession(Base):
    __tablename__ = "ai_chat_sessions"
    __table_args__ = (
        Index("ix_ai_session_host_user_updated", "host_id", "user_id", "updated_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(120), nullable=False, default="新しいセッション")
    is_auto_titled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_tab: Mapped[str] = mapped_column(String(32), nullable=False, default="resources")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AiChatMessage(Base):
    __tablename__ = "ai_chat_messages"
    __table_args__ = (
        Index("ix_ai_chat_host_user_time", "host_id", "user_id", "created_at"),
        Index("ix_ai_chat_session_id", "session_id", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("ai_chat_sessions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    tab: Mapped[str] = mapped_column(String(32), nullable=False, default="resources")
    role: Mapped[str] = mapped_column(String(16), nullable=False)  # user | model
    content: Mapped[str] = mapped_column(Text, nullable=False)
    context_summary: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AiConsoleTurn(Base):
    __tablename__ = "ai_console_turns"
    __table_args__ = (
        Index("ix_ai_console_turn_host_user", "host_id", "user_id", "updated_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("ai_chat_sessions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="always_ask")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    step_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    context_summary: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    contents_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    pending_actions_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    transcript_md: Mapped[str] = mapped_column(Text, nullable=False, default="")
    user_message_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model_message_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AgentUpdateJob(Base):
    __tablename__ = "agent_update_jobs"
    __table_args__ = (
        Index("ix_agent_update_job_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running")
    target_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    target_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    target_arch: Mapped[str] = mapped_column(String(32), nullable=False, default="amd64")
    force: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    apply_config: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    skip_binary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    total_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    success_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    results: Mapped[list[AgentUpdateHostResult]] = relationship(
        back_populates="job", cascade="all, delete-orphan", order_by="AgentUpdateHostResult.id.asc()"
    )


class AgentUpdateHostResult(Base):
    __tablename__ = "agent_update_host_results"
    __table_args__ = (
        Index("ix_agent_update_res_job", "job_id"),
        Index("ix_agent_update_res_host", "host_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("agent_update_jobs.id", ondelete="CASCADE"), nullable=False
    )
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    host_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    previous_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    new_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    previous_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    new_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    job: Mapped[AgentUpdateJob] = relationship(back_populates="results")


class WebsiteMonitor(Base):
    __tablename__ = "websites"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    host_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True
    )

    method: Mapped[str] = mapped_column(String(8), nullable=False, default="GET")
    expected_status: Mapped[str] = mapped_column(String(64), nullable=False, default="200-399")
    expected_keyword: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    check_interval_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    timeout_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    follow_redirects: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    tls_verify: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    tls_warn_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    tls_critical_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    basic_auth_username: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    basic_auth_password_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    middleware_patterns_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    tags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_final_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    last_resolved_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_server_header: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    last_powered_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    tls_status: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    tls_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    tls_not_before: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tls_not_after: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tls_days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tls_subject_cn: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    tls_issuer: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    tls_sans_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    tls_serial: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tls_fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tls_protocol: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    tls_cipher: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    tls_error: Mapped[str] = mapped_column(Text, nullable=False, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host | None] = relationship(back_populates="websites")
    checks: Mapped[list[WebsiteCheckSample]] = relationship(
        back_populates="website", cascade="all, delete-orphan"
    )


class WebsiteCheckSample(Base):
    __tablename__ = "website_check_samples"
    __table_args__ = (
        Index("ix_web_check_site_time", "website_id", "checked_at"),
        Index("ix_web_check_time", "checked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    website_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    checked_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    tls_status: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    tls_days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")

    website: Mapped[WebsiteMonitor] = relationship(back_populates="checks")


class UserPasskey(Base):
    __tablename__ = "user_passkeys"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    credential_id: Mapped[str] = mapped_column(String(512), unique=True, nullable=False, index=True)
    public_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    sign_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    name: Mapped[str] = mapped_column(String(128), nullable=False, default="Passkey")
    aaguid: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    transports_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    backup_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    backup_state: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship(back_populates="passkeys")


class PasskeyFlowToken(Base):
    __tablename__ = "passkey_flow_tokens"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    flow_type: Mapped[str] = mapped_column(String(32), nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    passkey_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    challenge_b64: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    return_origin: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    return_path: Mapped[str] = mapped_column(String(256), nullable=False, default="/")
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AsmContact(Base):
    __tablename__ = "asm_contacts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    organization: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    contact_method: Mapped[str] = mapped_column(String(32), nullable=False, default="email")
    contact_value: Mapped[str] = mapped_column(String(255), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    ip_assets: Mapped[list[AsmIpAsset]] = relationship(
        back_populates="contact",
        passive_deletes=True,
        order_by="AsmIpAsset.ip_address.asc()",
    )


class AsmIpAsset(Base):
    __tablename__ = "asm_ip_assets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    contact_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("asm_contacts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    contact: Mapped[AsmContact | None] = relationship(back_populates="ip_assets")
    scans: Mapped[list[AsmScanRun]] = relationship(
        back_populates="ip_asset",
        passive_deletes=True,
        order_by="AsmScanRun.scanned_at.desc()",
    )
    tickets: Mapped[list[AsmTicket]] = relationship(
        back_populates="ip_asset",
        passive_deletes=True,
        order_by="AsmTicket.created_at.desc()",
    )


class AsmScanRun(Base):
    __tablename__ = "asm_scan_runs"
    __table_args__ = (
        Index("ix_asm_scan_ip_time", "ip_address", "scanned_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ip_asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("asm_ip_assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scanner_host_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    scanner_host_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    scanner_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    port_specs_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="completed")
    results_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    scanned_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)

    ip_asset: Mapped[AsmIpAsset | None] = relationship(back_populates="scans")


class AsmTemplate(Base):
    __tablename__ = "asm_templates"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="general")
    subject_template: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    body_template: Mapped[str] = mapped_column(Text, nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AsmTicket(Base):
    __tablename__ = "asm_tickets"
    __table_args__ = (
        Index("ix_asm_ticket_status_updated", "status", "updated_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ticket_key: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    ip_asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("asm_ip_assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    contact_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("asm_contacts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    latest_scan_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("asm_scan_runs.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    asm_portal_ref: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    finding_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="investigating", index=True)
    last_template_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("asm_templates.id", ondelete="SET NULL"), nullable=True
    )
    draft_subject: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    draft_body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    replied_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    ip_asset: Mapped[AsmIpAsset | None] = relationship(back_populates="tickets")
    contact: Mapped[AsmContact | None] = relationship(foreign_keys=[contact_id])
    latest_scan: Mapped[AsmScanRun | None] = relationship(foreign_keys=[latest_scan_id])
    notes: Mapped[list[AsmTicketNote]] = relationship(
        back_populates="ticket",
        cascade="all, delete-orphan",
        order_by="AsmTicketNote.created_at.desc(), AsmTicketNote.id.desc()",
    )


class AsmTicketNote(Base):
    __tablename__ = "asm_ticket_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ticket_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("asm_tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    note_type: Mapped[str] = mapped_column(String(24), nullable=False, default="reply")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    author: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    ticket: Mapped[AsmTicket] = relationship(back_populates="notes")


class HostTrafficRule(Base):
    __tablename__ = "host_traffic_rules"
    __table_args__ = (
        Index("ix_traffic_rule_host", "host_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    chain: Mapped[str] = mapped_column(String(16), nullable=False, default="BOTH")
    src_ips_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    dst_ips_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    exclude_src_ips_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    exclude_dst_ips_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    bidirectional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    direction: Mapped[str] = mapped_column(String(16), nullable=False, default="both")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ip_version: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, default="all")
    src_port: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    dst_port: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    track_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="new_only")
    rate_limit_per_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    rate_limit_burst: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sync_status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    sync_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="traffic_rules")


class HostTrafficState(Base):
    __tablename__ = "host_traffic_states"

    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True
    )
    last_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    agent_rules_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    expected_rules_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_collected_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")

    host: Mapped[Host] = relationship(back_populates="traffic_state")


class TrafficLogEntry(TrafficLogBase):
    __tablename__ = "traffic_log_entries"
    __table_args__ = (
        Index("ix_traffic_log_host_time", "host_id", "observed_at"),
        Index("ix_traffic_log_host_rule_time", "host_id", "rule_id", "observed_at"),
        Index("ix_traffic_log_time", "observed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    agent_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    observed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    chain: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    in_iface: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    out_iface: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    proto: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tcp_flags: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    raw_line: Mapped[str] = mapped_column(Text, nullable=False, default="")


class DiscordBot(Base):
    __tablename__ = "discord_bots"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    bot_type: Mapped[str] = mapped_column(String(16), nullable=False, default="bot")
    bot_token_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    default_channel_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    webhook_url_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    username_override: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_test_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    rules: Mapped[list[HostNotificationRule]] = relationship(
        back_populates="bot",
        cascade="all, delete-orphan",
        order_by="HostNotificationRule.created_at.asc()",
    )


class HostNotificationRule(Base):
    __tablename__ = "host_notification_rules"
    __table_args__ = (
        Index("ix_notif_rule_host", "host_id"),
        Index("ix_notif_rule_bot", "bot_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    bot_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("discord_bots.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    events_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    channel_id_override: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    traffic_rule_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    cooldown_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    mention: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="notification_rules")
    bot: Mapped[DiscordBot] = relationship(back_populates="rules")


class HostNotificationState(Base):
    __tablename__ = "host_notification_states"

    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True
    )
    last_host_status: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    last_raid_smart_state: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_ceph_health: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    last_storage_ro_state: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_docker_unhealthy_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cooldowns_json: Mapped[dict[str, str]] = mapped_column(JSON, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="notification_state")


class NotificationDeliveryLog(Base):
    __tablename__ = "notification_delivery_logs"
    __table_args__ = (
        Index("ix_notif_log_host_time", "host_id", "created_at"),
        Index("ix_notif_log_bot_time", "bot_id", "created_at"),
        Index("ix_notif_log_time", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    bot_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("discord_bots.id", ondelete="SET NULL"), nullable=True
    )
    rule_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("host_notification_rules.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    title: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="sent")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class HostOsUpdateState(Base):
    __tablename__ = "host_os_update_states"

    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True
    )
    check_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    auto_apply_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="check_only")
    auto_reboot: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    exclude_packages_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    package_manager: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    supported: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    total_updates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    security_updates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reboot_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reboot_packages_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    packages_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)

    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_check_status: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    last_check_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_applied_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_auto_reboot_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    active_run_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    host: Mapped[Host] = relationship(back_populates="os_update_state")


class HostOsUpdateRun(Base):
    __tablename__ = "host_os_update_runs"
    __table_args__ = (
        Index("ix_os_update_runs_host_started", "host_id", "started_at"),
        Index("ix_os_update_runs_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    triggered_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(16), nullable=False, default="apply")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="security")
    agent_job_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="running")
    upgraded_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    upgraded_packages_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    reboot_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reboot_triggered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    output_tail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    host: Mapped[Host] = relationship(back_populates="os_update_runs")
