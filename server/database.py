from __future__ import annotations

import json
import uuid
from collections.abc import Generator
from datetime import datetime, timezone
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from server.config import settings


class Base(DeclarativeBase):
    pass


class TrafficLogBase(DeclarativeBase):
    pass


def _configure_sqlite(dbapi_connection, connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA busy_timeout=5000;")
    cursor.execute("PRAGMA cache_size=-65536;")
    cursor.execute("PRAGMA temp_store=MEMORY;")
    cursor.close()


def create_db_engine(db_url: str | None = None) -> Engine:
    url = db_url or settings.db_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine_kwargs: dict[str, object] = {}
    if url.startswith("sqlite") and ":memory:" not in url:
        engine_kwargs["pool_size"] = 5
        engine_kwargs["max_overflow"] = 30
    eng = create_engine(url, connect_args=connect_args, future=True, **engine_kwargs)
    if url.startswith("sqlite"):
        event.listen(eng, "connect", _configure_sqlite)
    return eng


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

traffic_log_engine = create_db_engine(settings.traffic_log_db_url)
TrafficLogSessionLocal = sessionmaker(
    bind=traffic_log_engine, autoflush=False, autocommit=False, expire_on_commit=False
)


def _derive_legacy_session_title(text_val: str | None) -> str:
    collapsed = " ".join((text_val or "").split()).strip()
    if not collapsed:
        return "以前のチャット履歴"
    if len(collapsed) <= 36:
        return collapsed
    return collapsed[:35].rstrip() + "…"


def _apply_lightweight_migrations(eng: Engine) -> None:
    """Idempotently add columns introduced after initial schema creation."""
    insp = inspect(eng)
    tables = set(insp.get_table_names())

    if "users" in tables:
        u_cols = {c["name"] for c in insp.get_columns("users")}
        if "token_version" not in u_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1"))

    if "hosts" in tables:
        cols = {c["name"] for c in insp.get_columns("hosts")}
        if "agent_sha256" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN agent_sha256 VARCHAR(64) NOT NULL DEFAULT ''"))
        if "connection_mode" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN connection_mode VARCHAR(16) NOT NULL DEFAULT 'direct'"))
        if "proxy_url_enc" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN proxy_url_enc TEXT NOT NULL DEFAULT ''"))
        if "last_connected_ip" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN last_connected_ip VARCHAR(64) NOT NULL DEFAULT ''"))
        if "console_user" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN console_user VARCHAR(64) NOT NULL DEFAULT ''"))
        if "uptime_sec" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN uptime_sec INTEGER"))
        if "status_changed_at" not in cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN status_changed_at DATETIME"))
                if {"status", "last_seen_at", "created_at"}.issubset(cols):
                    conn.execute(
                        text(
                            "UPDATE hosts "
                            "SET status_changed_at = COALESCE(last_seen_at, created_at) "
                            "WHERE status_changed_at IS NULL AND status IN ('online', 'offline')"
                        )
                    )

    if "host_enrollment_tokens" in tables:
        et_cols = {c["name"] for c in insp.get_columns("host_enrollment_tokens")}
        if "connection_mode" not in et_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE host_enrollment_tokens ADD COLUMN connection_mode VARCHAR(16) NOT NULL DEFAULT 'direct'"))
        if "server_url" not in et_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE host_enrollment_tokens ADD COLUMN server_url VARCHAR(512) NOT NULL DEFAULT ''"))
        if "proxy_url_enc" not in et_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE host_enrollment_tokens ADD COLUMN proxy_url_enc TEXT NOT NULL DEFAULT ''"))

    if "hosts" in tables and "host_enrollment_tokens" in tables:
        with eng.begin() as conn:
            conn.execute(
                text(
                    "UPDATE hosts "
                    "SET console_user = COALESCE("
                    "  ("
                    "    SELECT TRIM(t.console_user) "
                    "    FROM host_enrollment_tokens t "
                    "    WHERE t.host_id = hosts.id AND TRIM(t.console_user) != '' "
                    "    ORDER BY t.created_at DESC, t.id DESC "
                    "    LIMIT 1"
                    "  ), "
                    "  ''"
                    ") "
                    "WHERE TRIM(console_user) = ''"
                )
            )

    if "websites" in tables:
        w_cols = {c["name"] for c in insp.get_columns("websites")}
        if "basic_auth_username" not in w_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE websites ADD COLUMN basic_auth_username VARCHAR(256) NOT NULL DEFAULT ''"))
        if "basic_auth_password_enc" not in w_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE websites ADD COLUMN basic_auth_password_enc TEXT NOT NULL DEFAULT ''"))

    if "agent_update_jobs" in tables:
        job_cols = {c["name"] for c in insp.get_columns("agent_update_jobs")}
        if "apply_config" not in job_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE agent_update_jobs ADD COLUMN apply_config BOOLEAN NOT NULL DEFAULT 0"))
        if "skip_binary" not in job_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE agent_update_jobs ADD COLUMN skip_binary BOOLEAN NOT NULL DEFAULT 0"))

    if "metric_samples" in tables:
        ms_cols = {c["name"] for c in insp.get_columns("metric_samples")}
        if "agent_cpu_percent" not in ms_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE metric_samples ADD COLUMN agent_cpu_percent FLOAT"))
        if "agent_mem_rss_bytes" not in ms_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE metric_samples ADD COLUMN agent_mem_rss_bytes INTEGER"))

    if "ai_chat_messages" in tables:
        msg_cols = {c["name"] for c in insp.get_columns("ai_chat_messages")}
        if "session_id" not in msg_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE ai_chat_messages ADD COLUMN session_id VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_chat_session_id ON ai_chat_messages (session_id, id)"))

    if "ai_console_turns" in tables:
        turn_cols = {c["name"] for c in insp.get_columns("ai_console_turns")}
        if "session_id" not in turn_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE ai_console_turns ADD COLUMN session_id VARCHAR(64)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_console_turn_session_id ON ai_console_turns (session_id)"))

    if "ai_chat_sessions" in tables and ("ai_chat_messages" in tables or "ai_console_turns" in tables):
        with eng.begin() as conn:
            pairs: set[tuple[str, int]] = set()
            if "ai_chat_messages" in tables:
                msg_pairs = conn.execute(
                    text(
                        "SELECT DISTINCT m.host_id, m.user_id FROM ai_chat_messages m "
                        "JOIN hosts h ON h.id = m.host_id "
                        "JOIN users u ON u.id = m.user_id "
                        "WHERE m.session_id IS NULL AND m.user_id IS NOT NULL"
                    )
                ).fetchall()
                for hid, uid in msg_pairs:
                    pairs.add((str(hid), int(uid)))

            if "ai_console_turns" in tables:
                turn_pairs = conn.execute(
                    text(
                        "SELECT DISTINCT t.host_id, t.user_id FROM ai_console_turns t "
                        "JOIN hosts h ON h.id = t.host_id "
                        "JOIN users u ON u.id = t.user_id "
                        "WHERE t.session_id IS NULL AND t.user_id IS NOT NULL"
                    )
                ).fetchall()
                for hid, uid in turn_pairs:
                    pairs.add((str(hid), int(uid)))

            now_str = datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")
            for hid, uid in sorted(pairs):
                first_msg = None
                min_ts = None
                max_ts = None
                last_tab = "resources"
                if "ai_chat_messages" in tables:
                    first_row = conn.execute(
                        text(
                            "SELECT content FROM ai_chat_messages "
                            "WHERE host_id = :hid AND user_id = :uid AND session_id IS NULL AND role = 'user' "
                            "ORDER BY id ASC LIMIT 1"
                        ),
                        {"hid": hid, "uid": uid},
                    ).fetchone()
                    if first_row:
                        first_msg = first_row[0]
                    bounds = conn.execute(
                        text(
                            "SELECT MIN(created_at), MAX(created_at) FROM ai_chat_messages "
                            "WHERE host_id = :hid AND user_id = :uid AND session_id IS NULL"
                        ),
                        {"hid": hid, "uid": uid},
                    ).fetchone()
                    if bounds:
                        min_ts, max_ts = bounds[0], bounds[1]
                    tab_row = conn.execute(
                        text(
                            "SELECT tab FROM ai_chat_messages "
                            "WHERE host_id = :hid AND user_id = :uid AND session_id IS NULL "
                            "ORDER BY id DESC LIMIT 1"
                        ),
                        {"hid": hid, "uid": uid},
                    ).fetchone()
                    if tab_row and tab_row[0]:
                        last_tab = str(tab_row[0])

                if (min_ts is None or max_ts is None) and "ai_console_turns" in tables:
                    tbounds = conn.execute(
                        text(
                            "SELECT MIN(created_at), MAX(updated_at) FROM ai_console_turns "
                            "WHERE host_id = :hid AND user_id = :uid AND session_id IS NULL"
                        ),
                        {"hid": hid, "uid": uid},
                    ).fetchone()
                    if tbounds:
                        min_ts = min_ts or tbounds[0]
                        max_ts = max_ts or tbounds[1]
                        if last_tab == "resources":
                            last_tab = "console"

                sid = uuid.uuid4().hex[:16]
                title = _derive_legacy_session_title(first_msg)
                created_val = min_ts or now_str
                updated_val = max_ts or created_val
                conn.execute(
                    text(
                        "INSERT INTO ai_chat_sessions "
                        "(id, host_id, user_id, title, is_auto_titled, last_tab, created_at, updated_at) "
                        "VALUES (:id, :hid, :uid, :title, 0, :last_tab, :created_at, :updated_at)"
                    ),
                    {
                        "id": sid,
                        "hid": hid,
                        "uid": uid,
                        "title": title,
                        "last_tab": last_tab,
                        "created_at": created_val,
                        "updated_at": updated_val,
                    },
                )
                if "ai_chat_messages" in tables:
                    conn.execute(
                        text(
                            "UPDATE ai_chat_messages SET session_id = :sid "
                            "WHERE host_id = :hid AND user_id = :uid AND session_id IS NULL"
                        ),
                        {"sid": sid, "hid": hid, "uid": uid},
                    )
                if "ai_console_turns" in tables:
                    conn.execute(
                        text(
                            "UPDATE ai_console_turns SET session_id = :sid "
                            "WHERE host_id = :hid AND user_id = :uid AND session_id IS NULL"
                        ),
                        {"sid": sid, "hid": hid, "uid": uid},
                    )

    if "host_groups" in tables:
        now_str = datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")
        with eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT OR IGNORE INTO host_groups (id, name, description, is_system, created_at) "
                    "VALUES (:id, :name, :description, 1, :created_at)"
                ),
                {
                    "id": "unassigned",
                    "name": "Unassigned Group",
                    "description": "Default group for hosts without any assigned group",
                    "created_at": now_str,
                },
            )
            if "hosts" in tables and "host_group_memberships" in tables:
                conn.execute(
                    text(
                        "INSERT OR IGNORE INTO host_group_memberships (host_id, group_id) "
                        "SELECT h.id, :gid FROM hosts h "
                        "WHERE NOT EXISTS ("
                        "  SELECT 1 FROM host_group_memberships m WHERE m.host_id = h.id"
                        ")"
                    ),
                    {"gid": "unassigned"},
                )

    if "metric_samples" in tables:
        with eng.begin() as conn:
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_metric_collected_at ON metric_samples (collected_at)")
            )
    if "sbom_components" in tables:
        sc_cols = {c["name"] for c in insp.get_columns("sbom_components")}
        with eng.begin() as conn:
            if "scope" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN scope VARCHAR(16) NOT NULL DEFAULT 'host'"))
            if "container_id" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN container_id VARCHAR(64) NOT NULL DEFAULT ''"))
            if "container_name" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN container_name VARCHAR(128) NOT NULL DEFAULT ''"))
            if "container_image" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN container_image VARCHAR(256) NOT NULL DEFAULT ''"))
            if "source_name" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN source_name VARCHAR(256) NOT NULL DEFAULT ''"))
            if "source_version" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN source_version VARCHAR(128) NOT NULL DEFAULT ''"))
            if "distro_id" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN distro_id VARCHAR(32) NOT NULL DEFAULT ''"))
            if "distro_version" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN distro_version VARCHAR(32) NOT NULL DEFAULT ''"))
            if "os_managed" not in sc_cols:
                conn.execute(text("ALTER TABLE sbom_components ADD COLUMN os_managed BOOLEAN NOT NULL DEFAULT 0"))
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_comp_latest_host ON sbom_components (is_latest, host_id)")
            )
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_comp_latest_host_scope ON sbom_components (is_latest, host_id, scope)")
            )
    if "vulnerabilities" in tables:
        v_cols = {c["name"] for c in insp.get_columns("vulnerabilities")}
        if "affected_fixed_json" not in v_cols:
            with eng.begin() as conn:
                conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN affected_fixed_json JSON NOT NULL DEFAULT '{}'"))
    if "website_check_samples" in tables:
        with eng.begin() as conn:
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_web_check_time ON website_check_samples (checked_at)")
            )
    if "host_traffic_rules" in tables:
        tr_cols = {c["name"] for c in insp.get_columns("host_traffic_rules")}
        with eng.begin() as conn:
            if "src_ips_json" not in tr_cols:
                conn.execute(
                    text("ALTER TABLE host_traffic_rules ADD COLUMN src_ips_json JSON NOT NULL DEFAULT '[]'")
                )
            if "dst_ips_json" not in tr_cols:
                conn.execute(
                    text("ALTER TABLE host_traffic_rules ADD COLUMN dst_ips_json JSON NOT NULL DEFAULT '[]'")
                )
            if "exclude_src_ips_json" not in tr_cols:
                conn.execute(
                    text("ALTER TABLE host_traffic_rules ADD COLUMN exclude_src_ips_json JSON NOT NULL DEFAULT '[]'")
                )
            if "exclude_dst_ips_json" not in tr_cols:
                conn.execute(
                    text("ALTER TABLE host_traffic_rules ADD COLUMN exclude_dst_ips_json JSON NOT NULL DEFAULT '[]'")
                )
            if "bidirectional" not in tr_cols:
                conn.execute(
                    text("ALTER TABLE host_traffic_rules ADD COLUMN bidirectional BOOLEAN NOT NULL DEFAULT 0")
                )
            legacy_rows = conn.execute(
                text(
                    "SELECT id, direction, ip_address FROM host_traffic_rules "
                    "WHERE (src_ips_json IS NULL OR src_ips_json = '[]') "
                    "AND (dst_ips_json IS NULL OR dst_ips_json = '[]') "
                    "AND TRIM(ip_address) != ''"
                )
            ).fetchall()
            for row_id, direction, ip_addr in legacy_rows:
                ip_val = (ip_addr or "").strip()
                dir_val = (direction or "both").strip().lower()
                if dir_val == "src":
                    src_list, dst_list, bidir = [ip_val], [], 0
                elif dir_val == "dst":
                    src_list, dst_list, bidir = [], [ip_val], 0
                else:
                    src_list, dst_list, bidir = [], [ip_val], 1
                conn.execute(
                    text(
                        "UPDATE host_traffic_rules "
                        "SET src_ips_json = :src_ips, dst_ips_json = :dst_ips, bidirectional = :bidir "
                        "WHERE id = :id"
                    ),
                    {
                        "id": row_id,
                        "src_ips": json.dumps(src_list),
                        "dst_ips": json.dumps(dst_list),
                        "bidir": bidir,
                    },
                )


def init_traffic_log_db(target_engine: Engine | None = None) -> None:
    from server import models  # noqa: F401

    eng = target_engine or traffic_log_engine
    TrafficLogBase.metadata.create_all(bind=eng)


def init_db(target_engine: Engine | None = None) -> None:
    import sys

    from server import models  # noqa: F401
    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)
    _apply_lightweight_migrations(eng)
    if target_engine is None:
        init_traffic_log_db()

    auth_mod = sys.modules.get("server.auth")
    if auth_mod is not None and hasattr(auth_mod, "login_rate_limiter"):
        auth_mod.login_rate_limiter.reset()

    dashboard_mod = sys.modules.get("server.services.dashboard")
    if dashboard_mod is not None and hasattr(dashboard_mod, "invalidate_fleet_summary_cache"):
        dashboard_mod.invalidate_fleet_summary_cache()


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_traffic_log_db() -> Generator[Session, None, None]:
    db = TrafficLogSessionLocal()
    try:
        yield db
    finally:
        db.close()
