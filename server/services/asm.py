from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.agent_tunnel import tunnel_manager
from server.config import settings
from server.models import (
    AsmContact,
    AsmIpAsset,
    AsmScanRun,
    AsmTemplate,
    AsmTicket,
    AsmTicketNote,
    Host,
    utcnow,
)

ASM_STATUS_ORDER = ("investigating", "notified", "replied", "resolved")
ASM_STATUS_LABELS = {
    "investigating": "調査開始(ASM Portal)",
    "notified": "連絡",
    "replied": "返信あり",
    "resolved": "解決(ASM Portal)",
}
ASM_CONTACT_METHODS = ("email", "slack", "teams", "phone", "other")
ASM_CONTACT_METHOD_LABELS = {
    "email": "Email",
    "slack": "Slack",
    "teams": "Teams",
    "phone": "電話",
    "other": "その他",
}

ASM_PORT_PRESETS: list[dict[str, Any]] = [
    {
        "key": "web",
        "label": "Web (SSL含む)",
        "ports": ["80/tcp", "443/tcp", "8080/tcp", "8443/tcp"],
    },
    {
        "key": "mail",
        "label": "Mail",
        "ports": ["25/tcp", "465/tcp", "587/tcp", "110/tcp", "995/tcp", "143/tcp", "993/tcp"],
    },
    {
        "key": "dns",
        "label": "DNS",
        "ports": ["53/udp", "53/tcp"],
    },
    {
        "key": "smb",
        "label": "SMB",
        "ports": ["445/tcp", "139/tcp"],
    },
    {
        "key": "redis",
        "label": "Redis",
        "ports": ["6379/tcp"],
    },
    {
        "key": "rdbms",
        "label": "RDBMS",
        "ports": ["3306/tcp", "5432/tcp", "1433/tcp", "1521/tcp"],
    },
]

_PORT_HINT_BY_PORT = {
    80: "web",
    443: "web",
    8000: "web",
    8080: "web",
    8443: "web",
    8888: "web",
    25: "mail",
    110: "mail",
    143: "mail",
    465: "mail",
    587: "mail",
    993: "mail",
    995: "mail",
    53: "dns",
    139: "smb",
    445: "smb",
    6379: "redis",
    1433: "rdbms",
    1521: "rdbms",
    3306: "rdbms",
    5432: "rdbms",
}

_PORT_TAG_RE = re.compile(r"^(\d{1,5})\s*/\s*(tcp|udp)(?:\s*:\s*([a-zA-Z0-9_-]+))?$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")
_VALID_HINTS = {"web", "mail", "dns", "smb", "redis", "rdbms"}


class AsmServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def validate_ip_address(raw: str) -> str:
    trimmed = (raw or "").strip()
    if not trimmed:
        raise AsmServiceError("IPアドレスを入力してください", 400)
    try:
        ip_obj = ipaddress.ip_address(trimmed)
    except ValueError as exc:
        raise AsmServiceError(f"不正な IP アドレスです: {trimmed}", 400) from exc

    if ip_obj.is_loopback:
        raise AsmServiceError(f"ループバック IP ({ip_obj}) はスキャン/登録できません", 400)
    if ip_obj.is_link_local:
        raise AsmServiceError(f"リンクローカル IP ({ip_obj}) はスキャン/登録できません", 400)
    if ip_obj.is_multicast or ip_obj.is_unspecified:
        raise AsmServiceError(f"マルチキャスト/未指定 IP ({ip_obj}) はスキャン/登録できません", 400)
    return str(ip_obj)


def parse_port_specs(raw_specs: list[str], max_ports: int | None = None) -> list[dict[str, Any]]:
    limit = max_ports or settings.asm_scan_max_ports
    if not raw_specs:
        raise AsmServiceError("ポートを1つ以上指定してください（例: 443/tcp）", 400)

    seen: set[str] = set()
    parsed: list[dict[str, Any]] = []
    for raw in raw_specs:
        token = (raw or "").strip()
        if not token:
            continue
        m = _PORT_TAG_RE.match(token)
        if not m:
            raise AsmServiceError(
                f"ポート形式が不正です: '{token}' （例: 443/tcp, 53/udp）",
                400,
            )
        port_num = int(m.group(1))
        if port_num < 1 or port_num > 65535:
            raise AsmServiceError(f"ポート番号が範囲外です: {port_num}", 400)
        proto = m.group(2).lower()
        explicit_hint = (m.group(3) or "").lower()
        hint = explicit_hint if explicit_hint in _VALID_HINTS else _PORT_HINT_BY_PORT.get(port_num, "")
        key = f"{port_num}/{proto}"
        if key in seen:
            continue
        seen.add(key)
        item: dict[str, Any] = {"port": port_num, "proto": proto}
        if hint:
            item["hint"] = hint
        parsed.append(item)

    if not parsed:
        raise AsmServiceError("有効なポート指定がありません", 400)
    if len(parsed) > limit:
        raise AsmServiceError(f"ポート指定は最大 {limit} 件までです", 400)
    return parsed


def _host_matches_target(host: Host, target: str) -> bool:
    t = target.strip().lower()
    if not t:
        return False
    return t in {
        (host.id or "").lower(),
        (host.last_connected_ip or "").lower(),
        (host.name or "").lower(),
        (host.hostname or "").lower(),
    }


def list_scanner_candidates(db: Session) -> tuple[Host | None, list[Host]]:
    hosts = db.query(Host).order_by(Host.name.asc()).all()
    target = (settings.asm_scanner_host or "").strip()
    matched = [h for h in hosts if _host_matches_target(h, target)]
    default_host: Host | None = None
    if matched:
        matched.sort(key=lambda h: (0 if h.status == "online" else 1, h.name.lower()))
        default_host = matched[0]
    return default_host, hosts


def resolve_scanner_host(db: Session, scanner_host_id: str | None = None) -> Host:
    if scanner_host_id and scanner_host_id.strip():
        host = db.get(Host, scanner_host_id.strip())
        if not host:
            raise AsmServiceError(f"指定されたスキャナーホストが見つかりません: {scanner_host_id}", 404)
        return host

    default_host, _ = list_scanner_candidates(db)
    if not default_host:
        raise AsmServiceError(
            f"既定スキャナー ({settings.asm_scanner_host}) が HostOps に登録されていません",
            404,
        )
    return default_host


def get_or_create_ip_asset(db: Session, ip_address: str) -> AsmIpAsset:
    norm_ip = validate_ip_address(ip_address)
    asset = db.query(AsmIpAsset).filter(AsmIpAsset.ip_address == norm_ip).first()
    if asset:
        return asset
    now = utcnow()
    asset = AsmIpAsset(
        id=uuid.uuid4().hex[:16],
        ip_address=norm_ip,
        label="",
        contact_id=None,
        notes="",
        created_at=now,
        updated_at=now,
    )
    db.add(asset)
    db.flush()
    return asset


async def execute_banner_scan(
    db: Session,
    *,
    ip_address: str,
    raw_port_specs: list[str],
    scanner_host_id: str | None = None,
    timeout_sec: int | None = None,
    ticket_id: str | None = None,
    actor: str = "",
) -> AsmScanRun:
    norm_ip = validate_ip_address(ip_address)
    parsed_ports = parse_port_specs(raw_port_specs)
    port_spec_strs = [f"{p['port']}/{p['proto']}" for p in parsed_ports]

    scanner = resolve_scanner_host(db, scanner_host_id)
    if scanner.connection_mode == "reverse" and not tunnel_manager.is_connected(scanner.id):
        raise AsmServiceError(
            f"スキャナーホスト {scanner.name} ({scanner.last_connected_ip or scanner.id}) の Reverse トンネルが未接続です",
            503,
        )

    asset = get_or_create_ip_asset(db, norm_ip)
    eff_timeout = max(1, min(10, int(timeout_sec or settings.asm_scan_timeout_sec)))

    ticket: AsmTicket | None = None
    if ticket_id and ticket_id.strip():
        ticket = db.get(AsmTicket, ticket_id.strip())
        if not ticket:
            raise AsmServiceError("指定されたチケットが見つかりません", 404)

    scanner_ip = scanner.last_connected_ip or settings.asm_scanner_host
    scan_id = uuid.uuid4().hex[:16]
    req_timeout = max(45.0, float(eff_timeout) * 6.0)

    try:
        payload = await agent_client.request_json(
            scanner,
            "POST",
            "/api/v1/asm/scan",
            json_body={
                "target_ip": norm_ip,
                "ports": parsed_ports,
                "timeout_sec": eff_timeout,
            },
            timeout=req_timeout,
        )
        run = AsmScanRun(
            id=scan_id,
            ip_asset_id=asset.id,
            ip_address=norm_ip,
            scanner_host_id=scanner.id,
            scanner_host_name=scanner.name,
            scanner_ip=scanner_ip,
            port_specs_json=port_spec_strs,
            status="completed",
            results_json=list(payload.get("results") or []),
            error_message="",
            duration_ms=payload.get("duration_ms"),
            created_by=actor,
            scanned_at=utcnow(),
        )
    except AgentError as exc:
        run = AsmScanRun(
            id=scan_id,
            ip_asset_id=asset.id,
            ip_address=norm_ip,
            scanner_host_id=scanner.id,
            scanner_host_name=scanner.name,
            scanner_ip=scanner_ip,
            port_specs_json=port_spec_strs,
            status="failed",
            results_json=[],
            error_message=str(exc),
            duration_ms=None,
            created_by=actor,
            scanned_at=utcnow(),
        )

    db.add(run)
    asset.updated_at = utcnow()
    if ticket is not None and run.status == "completed":
        ticket.latest_scan_id = run.id
        ticket.updated_at = utcnow()
    db.commit()
    db.refresh(run)
    return run


_DEFAULT_TEMPLATES: list[dict[str, Any]] = [
    {
        "name": "初回通知（Web・TLS証明書）",
        "category": "web",
        "is_default": True,
        "subject_template": "[ASM通知 {{ticket_key}}] {{ip_address}} のWebサービス/SSL証明書に関するご確認のお願い",
        "body_template": (
            "{{contact_org}} {{contact_name}} 様\n\n"
            "平素より大変お世話になっております。\n"
            "国家サイバー統括室 ASM Portal における外部公開資産の検知結果に基づき、ご連絡いたします。\n\n"
            "■ 管理情報\n"
            "- チケット番号: {{ticket_key}}\n"
            "- ASM Portal 参照番号: {{asm_portal_ref}}\n"
            "- 対象 IP アドレス: {{ip_address}} ({{ip_label}})\n"
            "- 重要度: {{severity}}\n\n"
            "■ 検知内容\n"
            "{{finding_summary}}\n\n"
            "■ 実機確認結果（スキャン元: {{scanner_ip}} / 確認日時: {{scan_date}}）\n"
            "- 開放ポート: {{open_ports}}\n"
            "{{scan_summary}}\n\n"
            "■ SSL/TLS 証明書情報\n"
            "{{ssl_summary}}\n\n"
            "■ ご確認いただきたい事項\n"
            "1. 当該サービスの公開要否および利用状況\n"
            "2. 脆弱性または古いミドルウェア・証明書の更新計画\n"
            "3. 対応予定時期・現状のご回答\n\n"
            "お忙しいところ恐れ入りますが、ご確認のうえ本連絡へご返信いただけますと幸いです。"
        ),
    },
    {
        "name": "初回通知（公開サービス・DB/Redis/SMB）",
        "category": "db",
        "is_default": False,
        "subject_template": "[ASM緊急確認 {{ticket_key}}] {{ip_address}} における管理・データストアポート公開の確認",
        "body_template": (
            "{{contact_org}} {{contact_name}} 様\n\n"
            "平素よりお世話になっております。\n"
            "ASM Portal にて外部インターネットから到達可能なサービスが検知されましたのでご連絡いたします。\n\n"
            "■ 対象資産\n"
            "- チケット番号: {{ticket_key}} (ASM参照: {{asm_portal_ref}})\n"
            "- 対象 IP: {{ip_address}} ({{ip_label}})\n"
            "- 重要度: {{severity}}\n\n"
            "■ 検知内容\n"
            "{{finding_summary}}\n\n"
            "■ ポート・バナー確認結果（{{scanner_ip}} より {{scan_date}} に実施）\n"
            "{{scan_summary}}\n\n"
            "外部からの直接アクセスが不要な場合は、ファイアウォール／セキュリティグループ等によるアクセス制限をご検討ください。\n"
            "対応状況・ご方針についてご返信をお願いいたします。"
        ),
    },
    {
        "name": "再通知（リマインド）",
        "category": "reminder",
        "is_default": False,
        "subject_template": "[再送・ご確認のお願い {{ticket_key}}] {{ip_address}} のASM検知事項について",
        "body_template": (
            "{{contact_org}} {{contact_name}} 様\n\n"
            "先般ご連絡いたしました下記案件につきまして、その後のご状況はいかがでしょうか。\n\n"
            "- チケット番号: {{ticket_key}} (ASM参照: {{asm_portal_ref}})\n"
            "- 対象 IP: {{ip_address}} ({{ip_label}})\n"
            "- 検知内容: {{finding_summary}}\n\n"
            "すでに対応済みの場合は、再確認のためお手数ですがその旨ご一報いただけますと幸いです。\n"
            "よろしくお願いいたします。"
        ),
    },
    {
        "name": "解決確認・クローズ連絡",
        "category": "resolved",
        "is_default": False,
        "subject_template": "[ASM解決確認 {{ticket_key}}] {{ip_address}} の対応完了について",
        "body_template": (
            "{{contact_org}} {{contact_name}} 様\n\n"
            "ご対応ならびにご連絡いただきありがとうございました。\n"
            "下記案件について、再確認の結果問題が解消されていることを確認いたしましたので、ASM Portal 上でも「解決」としてクローズいたします。\n\n"
            "- チケット番号: {{ticket_key}} (ASM参照: {{asm_portal_ref}})\n"
            "- 対象 IP: {{ip_address}} ({{ip_label}})\n"
            "- 最新確認結果 ({{scan_date}}):\n"
            "{{scan_summary}}\n\n"
            "引き続きよろしくお願いいたします。"
        ),
    },
]


def ensure_default_templates(db: Session) -> None:
    count = db.query(func.count(AsmTemplate.id)).scalar() or 0
    if count > 0:
        return
    now = utcnow()
    for item in _DEFAULT_TEMPLATES:
        db.add(
            AsmTemplate(
                id=uuid.uuid4().hex[:16],
                name=item["name"],
                category=item["category"],
                subject_template=item["subject_template"],
                body_template=item["body_template"],
                is_default=bool(item["is_default"]),
                created_at=now,
                updated_at=now,
            )
        )
    db.commit()


def build_scan_summary_texts(scan: AsmScanRun | None) -> tuple[str, str, str]:
    if not scan:
        return ("(未スキャン)", "(ポートスキャン未実施)", "(TLS証明書情報なし)")
    results = list(scan.results_json or [])
    open_ports: list[str] = []
    summary_lines: list[str] = []
    ssl_lines: list[str] = []

    for r in results:
        spec = str(r.get("spec") or f"{r.get('port', '?')}/{r.get('proto', 'tcp')}")
        status = str(r.get("status") or "unknown")
        service = str(r.get("service") or "")
        banner = str(r.get("banner") or "").strip()
        if status == "open":
            open_ports.append(spec)
        line = f"- {spec} [{status}]"
        if service:
            line += f" ({service})"
        if banner:
            compact = " | ".join(part.strip() for part in banner.splitlines() if part.strip())
            if len(compact) > 260:
                compact = compact[:257] + "..."
            line += f": {compact}"
        elif r.get("error"):
            line += f": {r.get('error')}"
        summary_lines.append(line)

        tls_info = r.get("tls")
        if isinstance(tls_info, dict) and tls_info.get("present"):
            cn = tls_info.get("subject_cn") or "-"
            issuer = tls_info.get("issuer") or "-"
            not_after = tls_info.get("not_after") or "-"
            days = tls_info.get("days_remaining")
            days_txt = f"{days}日" if days is not None else "-"
            ver = tls_info.get("version") or "-"
            verified = "検証OK" if tls_info.get("verified") else f"要確認({tls_info.get('verify_error') or 'unverified'})"
            sans = ", ".join(tls_info.get("sans") or []) or "-"
            ssl_lines.append(
                f"- {spec}: CN={cn}, Issuer={issuer}, 有効期限={not_after} (残{days_txt}), {ver}, {verified}, SAN=[{sans}]"
            )

    open_csv = ", ".join(open_ports) if open_ports else "(開放ポートなし)"
    summary_txt = "\n".join(summary_lines) if summary_lines else "(スキャン結果なし)"
    ssl_txt = "\n".join(ssl_lines) if ssl_lines else "(TLS証明書は検出されませんでした)"
    return open_csv, summary_txt, ssl_txt


def render_template_text(
    subject_tmpl: str,
    body_tmpl: str,
    context: dict[str, str],
) -> tuple[str, str]:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(1)
        return context.get(key, "")

    subj = _PLACEHOLDER_RE.sub(_sub, subject_tmpl or "").strip()
    body = _PLACEHOLDER_RE.sub(_sub, body_tmpl or "")
    return subj, body


def next_ticket_key(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"ASM-{year}-"
    existing = (
        db.query(AsmTicket.ticket_key)
        .filter(AsmTicket.ticket_key.like(f"{prefix}%"))
        .all()
    )
    max_seq = 0
    for (key,) in existing:
        tail = str(key)[len(prefix):]
        if tail.isdigit():
            max_seq = max(max_seq, int(tail))
    return f"{prefix}{max_seq + 1:04d}"


def transition_ticket_status(
    db: Session,
    ticket: AsmTicket,
    *,
    new_status: str,
    actor: str,
    note_content: str = "",
    note_type: str = "status_change",
) -> None:
    if new_status not in ASM_STATUS_ORDER:
        raise AsmServiceError(f"不正なステータスです: {new_status}", 400)

    old_status = ticket.status
    now = utcnow()
    ticket.status = new_status
    ticket.updated_at = now
    if new_status == "notified" and ticket.notified_at is None:
        ticket.notified_at = now
    elif new_status == "replied" and ticket.replied_at is None:
        ticket.replied_at = now
    elif new_status == "resolved" and ticket.resolved_at is None:
        ticket.resolved_at = now

    old_label = ASM_STATUS_LABELS.get(old_status, old_status)
    new_label = ASM_STATUS_LABELS.get(new_status, new_status)
    cleaned_note = (note_content or "").strip()
    if cleaned_note:
        if old_status != new_status and note_type == "status_change":
            final_text = f"[{old_label} → {new_label}] {cleaned_note}"
        else:
            final_text = cleaned_note
        db.add(
            AsmTicketNote(
                ticket_id=ticket.id,
                note_type=note_type if note_type in ("reply", "memo", "status_change") else "status_change",
                content=final_text,
                author=actor,
                created_at=now,
            )
        )
    elif old_status != new_status:
        db.add(
            AsmTicketNote(
                ticket_id=ticket.id,
                note_type="status_change",
                content=f"ステータスを変更: {old_label} → {new_label}",
                author=actor,
                created_at=now,
            )
        )
