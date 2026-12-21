from __future__ import annotations

import importlib
import os
import re
import tempfile
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from elpa import build_conversations, read_evtx, read_pcap, read_text_log
from elpa.export import (
    CONVERSATION_COLUMNS,
    LOG_COLUMNS,
    PACKET_COLUMNS,
    ColumnChoice,
    table_rows,
    to_csv,
)
from elpa.filters import FilterCond, load_filters, translate_query as translate_filter_query
from elpa.layer_help import build_layer_help
from elpa.lecture import build_incident_lecture
from elpa.limits import MAX_FILE_BYTES
from elpa.models import Record
from elpa.notes import StudyNote, render_note
from elpa.rules import Alert, evaluate_rules, load_rules
from elpa.timeline import TimeSettings, build_timeline
from elpa.tooltip import load_glossary

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
_MAX_JSON_BYTES = 1 * 1024 * 1024
_MAX_ITEMS = 64
_MAX_STR_LEN = 256
_MAX_RAW_LEN = 16384
_MAX_EXPORT_ROWS = 5000
_MAX_EXPORT_COLUMNS = 30
_MAX_CELL_LEN = 4096
_DEFAULT_CORS_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
_ALLOWED_SOURCES = frozenset({"log", "packet", "pcap", "sshd", "access", "evtx", "conversation"})
_ALLOWED_SUFFIXES = frozenset({".log", ".txt", ".pcap", ".pcapng", ".evtx"})
app = FastAPI(title="ELPA API")


def _parse_cors_origins(raw: str) -> list[str]:
    origins = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if (
            origin
            and "*" not in origin
            and origin.startswith(("http://", "https://"))
            and len(origin.split("://", 1)[1]) > 0
            and not any(ch.isspace() for ch in origin)
            and origin not in origins
        ):
            origins.append(origin)
    return origins


def _load_cors_origins() -> list[str]:
    raw = os.getenv("ELPA_ALLOWED_ORIGINS")
    if raw is None or not raw.strip():
        raw = os.getenv("ELPA_CORS_ORIGINS")
    if raw is None or not raw.strip():
        raw = _DEFAULT_CORS_ORIGINS
    return _parse_cors_origins(raw)


_origins = _load_cors_origins()


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, exc: Exception):
    return JSONResponse({"detail": "요청 처리 중 오류가 발생했습니다"}, status_code=500)


@app.middleware("http")
async def reject_oversize_upload(request: Request, call_next):
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        if not raw_len.isascii() or not raw_len.isdigit():
            return JSONResponse({"detail": "요청 크기 헤더(Content-Length)가 올바르지 않습니다"}, status_code=400)
        limit = MAX_FILE_BYTES if request.url.path == "/api/analyze/upload" else _MAX_JSON_BYTES
        if int(raw_len) > limit:
            msg = "파일 크기가 10MB 제한을 넘었습니다" if limit == MAX_FILE_BYTES else "요청 크기가 허용 한도를 넘었습니다"
            return JSONResponse({"detail": msg}, status_code=413)
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=bool(_origins),
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
    expose_headers=["Content-Disposition"],
)


def _safe_data(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return [_safe_data(item) for item in value]
    if isinstance(value, dict):
        return {key: _safe_data(item) for key, item in value.items()}
    return value


def _sources(
    log_path: Path | None,
    packet_path: Path | None,
    log_type: str,
    settings: TimeSettings,
    *,
    log_name: str | None = None,
    packet_name: str | None = None,
):
    if not log_path:
        log_result = None
    elif log_type == "evtx":
        log_result = read_evtx(str(log_path))
    else:
        log_result = read_text_log(str(log_path), log_type)
    packet_result = read_pcap(str(packet_path)) if packet_path else None
    logs = log_result.records if log_result else []
    packets = packet_result.records if packet_result else []
    alerts = evaluate_rules(logs, target=log_type, settings=settings) if logs else []
    alerts += evaluate_rules(packets, target="pcap", settings=settings) if packets else []
    conversations = build_conversations(packets)
    records = [
        {"record_id": f"{source}:{record.line_number}", "source": source, **asdict(record)}
        for source, items in (("log", logs), ("packet", packets))
        for record in items
    ]
    rules, _ = load_rules()
    rule_by_id = {rule.id: rule for rule in rules}
    alert_data = []
    for index, alert in enumerate(alerts):
        item = asdict(alert)
        item["alert_id"] = f"{alert.rule_id}:{index + 1}"
        item.update(verdict="추가 확인 필요", verdict_evidence=[], verdict_reason="")
        alert_data.append(item)
    try:
        verdict = importlib.import_module("elpa.verdict")
    except ImportError:
        verdict = None
    if verdict and hasattr(verdict, "attach_verdicts"):
        alerts = verdict.attach_verdicts(alerts, logs, conversations)
        for item, alert in zip(alert_data, alerts):
            item.update(asdict(alert))
    timeline = build_timeline(logs, log_type, settings) + build_timeline(packets, "pcap", settings)
    summary = {
        "log_count": len(logs), "packet_count": len(packets),
        "alert_count": len(alerts), "conversation_count": len(conversations),
        "unparsed_count": (log_result.unparsed if log_result else 0) + (packet_result.unparsed if packet_result else 0),
    }
    return {
        "scenario_id": None,
        "log_name": log_name if log_name is not None else (log_path.name if log_path else None),
        "packet_name": packet_name if packet_name is not None else (packet_path.name if packet_path else None),
        "records": records,
        "alerts": alert_data,
        "conversations": [_safe_data(item) for item in conversations],
        "timeline": [_safe_data(item) for item in timeline],
        "summary": summary,
        "_logs": logs, "_packets": packets, "_alerts": alerts,
        "_rules": rule_by_id, "_settings": settings, "_log_type": log_type,
    }


def _scenario_paths(scenario_id: str) -> tuple[Path | None, Path | None]:
    options = {
        "ssh_repeated_fail": (EXAMPLES / "ssh_repeated_fail" / "auth.log", EXAMPLES / "ssh_repeated_fail" / "ssh_repeated_fail.pcap"),
        "dns_query_answer": (None, EXAMPLES / "dns_query_answer" / "dns_query_answer.pcap"),
        "udp_one_side": (None, EXAMPLES / "udp_one_side" / "udp_one_side.pcap"),
    }
    if not isinstance(scenario_id, str) or scenario_id not in options:
        raise HTTPException(404, "시나리오를 찾을 수 없습니다")
    log, packet = options[scenario_id]
    if scenario_id == "ssh_repeated_fail" and (not packet or not packet.is_file()):
        packet = EXAMPLES / "dns_query_answer" / "dns_query_answer.pcap"
    return (log if log and log.is_file() else None, packet if packet and packet.is_file() else None)


def _analyze_scenario(
    scenario_id: str,
    log_tz: str = "Asia/Seoul",
    window_seconds: int = 5,
    sshd_year: int | None = None,
):
    log_path, packet_path = _scenario_paths(scenario_id)
    if sshd_year is not None:
        year = sshd_year
    else:
        year = datetime.now().year
        if log_path:
            import re
            match = re.search(rb"\b((?:19|20)\d{2})\b", log_path.read_bytes()[:65536])
            if match:
                year = int(match.group(1))
    data = _sources(log_path, packet_path, "sshd", TimeSettings(log_tz=log_tz, sshd_year=year, window_seconds=window_seconds))
    data["scenario_id"] = scenario_id
    return data


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/scenarios")
def scenarios():
    result = []
    for scenario_id, title in (
        ("ssh_repeated_fail", "SSH 로그인 실패"),
        ("dns_query_answer", "DNS 질문과 대답"),
        ("udp_one_side", "한쪽 방향만 보이는 UDP 대화"),
    ):
        log, packet = _scenario_paths(scenario_id)
        data = _analyze_scenario(scenario_id)
        ips = sorted({record.fields.get(key) for record in data["_logs"] + data["_packets"] for key in ("srcip", "src", "dst") if record.fields.get(key)})
        result.append({
            "id": scenario_id, "title": title,
            "stages": [name for name, path in (("log", log), ("packet", packet)) if path],
            "log_file": log.name if log else None, "packet_file": packet.name if packet else None,
            "line_count": len(data["_logs"]), "packet_count": len(data["_packets"]),
            "alert_count": len(data["_alerts"]), "ips": ips,
        })
    return result


@app.post("/api/analyze/scenario/{scenario_id}")
def analyze_scenario(
    scenario_id: str,
    log_tz: str = Query("Asia/Seoul"),
    sshd_year: int | None = Query(None),
    window_seconds: int = Query(5),
):
    _validate_tz(log_tz)
    if not 1 <= window_seconds <= 60:
        raise HTTPException(400, "window_seconds는 1~60 사이여야 합니다")
    if sshd_year is not None and not 1970 <= sshd_year <= 2100:
        raise HTTPException(400, "sshd_year는 1970~2100 사이여야 합니다")
    data = _analyze_scenario(
        scenario_id,
        log_tz=log_tz,
        window_seconds=window_seconds,
        sshd_year=sshd_year,
    )
    for key in ("_logs", "_packets", "_alerts", "_rules", "_settings", "_log_type"):
        del data[key]
    return data


def _validate_tz(log_tz: str) -> str:
    try:
        if not isinstance(log_tz, str) or not log_tz or len(log_tz) > 64:
            raise ValueError
        ZoneInfo(log_tz)
    except (ZoneInfoNotFoundError, ValueError, KeyError, OSError):
        raise HTTPException(400, "올바른 시간대(log_tz)가 아닙니다")
    return log_tz


def _safe_upload_suffix(filename: str | None) -> str:
    name = filename or ""
    if "\x00" in name or ".." in name or "/" in name or "\\" in name or len(name) > _MAX_STR_LEN:
        raise HTTPException(400, "올바르지 않은 파일 이름입니다")
    suffix = Path(name).suffix.lower()
    return suffix if suffix in _ALLOWED_SUFFIXES else ".dat"


def _make_preview_lines(content: bytes, max_lines: int = 20, max_len: int = 240) -> tuple[list[str], bool]:
    """Generate preview lines from raw bytes.

    Returns (preview_lines, preview_truncated).
    preview_truncated is True if total lines > max_lines or any line was truncated.
    """
    decoded = content.decode("utf-8", errors="replace")
    lines = decoded.split("\n")

    preview_lines: list[str] = []
    truncated = False

    # Check if total lines exceed max_lines
    more_lines = len(lines) > max_lines

    for i, line in enumerate(lines):
        if i >= max_lines:
            break
        # Remove NUL bytes
        clean = line.replace("\x00", "")
        # Replace control chars (except \t) with \xHH
        cleaned = ""
        for ch in clean:
            if ch == "\t":
                cleaned += "\t"
            elif ord(ch) < 0x20:
                cleaned += f"\\x{ord(ch):02x}"
            else:
                cleaned += ch
        # Truncate if longer than max_len
        if len(cleaned) > max_len:
            cleaned = cleaned[:max_len] + "…"
            truncated = True
        preview_lines.append(cleaned)

    # If there are more lines than max_lines, truncated
    if more_lines:
        truncated = True

    # Pad with empty strings if fewer than max_lines
    while len(preview_lines) < max_lines:
        preview_lines.append("")

    return preview_lines, truncated


def _make_unsupported_log(content: bytes, log_type: str, has_records: bool) -> dict | None:
    """Build unsupported_log dict when parsed records are 0.

    Returns None if has_records is True (supported log, no unsupported_log needed).
    """
    if has_records:
        return None

    stripped = content.strip()

    # 1. Empty
    if not stripped:
        preview_lines, preview_truncated = _make_preview_lines(content)
        return {
            "reason_code": "empty",
            "reason": "올린 로그 파일이 비어 있어 읽을 내용이 없습니다.",
            "preview_lines": preview_lines,
            "preview_truncated": preview_truncated,
        }

    # 2. Binary check: NUL bytes, high replacement char ratio, high control char ratio
    has_nul = b"\x00" in content
    decoded = content.decode("utf-8", errors="replace")
    ff_ratio = decoded.count("\ufffd") / len(decoded) if decoded else 0
    ctl_chars = sum(1 for c in decoded if c not in "\t\n\r" and ord(c) < 0x20)
    ctl_ratio = ctl_chars / len(decoded) if decoded else 0

    if has_nul or ff_ratio > 0.1 or ctl_ratio > 0.3:
        preview_lines, preview_truncated = _make_preview_lines(content)
        return {
            "reason_code": "binary",
            "reason": "텍스트 로그로 읽을 수 없는 파일입니다(바이너리 파일일 수 있습니다).",
            "preview_lines": preview_lines,
            "preview_truncated": preview_truncated,
        }

    # 3. Check timestamp patterns in first 5 lines
    lines = decoded.split("\n")
    timestamp_patterns = [
        r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}",  # syslog: Nov 23 22:27:00
        r"^\d{4}-\d{2}-\d{2}",  # ISO date: 2026-11-23
        r"^\[",  # bracketed: [23/Nov/2026:22:27:00
        r"^\d{2}/[A-Za-z]{3}/\d{4}",  # DD/Mon/YYYY: 23/Nov/2026
    ]

    has_timestamp = False
    for line in lines[:5]:
        for pattern in timestamp_patterns:
            if re.search(pattern, line):
                has_timestamp = True
                break
        if has_timestamp:
            break

    # 4. Determine reason based on timestamp presence
    if not has_timestamp:
        # missing_timestamp
        preview_lines, preview_truncated = _make_preview_lines(content)
        reason = "줄에 날짜·시각이 없어 지원하는 로그 형식으로 읽을 수 없습니다. 개발 서버 콘솔 로그처럼 시각이 없는 로그는 지원하지 않습니다."
        return {
            "reason_code": "missing_timestamp",
            "reason": reason,
            "preview_lines": preview_lines,
            "preview_truncated": preview_truncated,
        }
    else:
        # format_mismatch
        if log_type == "evtx":
            reason = "Windows .evtx 형식과 맞지 않아 읽은 줄이 없습니다."
        else:
            reason = "표준 Linux auth.log(sshd) 또는 Apache/Nginx access.log 형식과 맞지 않아 읽은 줄이 없습니다."
        preview_lines, preview_truncated = _make_preview_lines(content)
        return {
            "reason_code": "format_mismatch",
            "reason": reason,
            "preview_lines": preview_lines,
            "preview_truncated": preview_truncated,
        }


def _parse_record(raw_rec: Any) -> Record:
    if not isinstance(raw_rec, dict) or not set(raw_rec).issubset({"line_number", "kind", "fields", "raw"}):
        raise HTTPException(400, "record 형식이 올바르지 않습니다")
    line_number = raw_rec.get("line_number")
    kind = raw_rec.get("kind")
    raw_text = raw_rec.get("raw", "")
    fields = raw_rec.get("fields", {})
    if (
        isinstance(line_number, bool) or not isinstance(line_number, int) or line_number < 0
        or not isinstance(kind, str) or len(kind) > _MAX_STR_LEN
        or not isinstance(raw_text, str) or len(raw_text) > _MAX_RAW_LEN
        or not isinstance(fields, dict) or len(fields) > _MAX_ITEMS
    ):
        raise HTTPException(400, "record 형식이 올바르지 않습니다")
    clean_fields: dict[str, str | None] = {}
    for k, v in fields.items():
        if not isinstance(k, str) or len(k) > _MAX_STR_LEN or (v is not None and (not isinstance(v, str) or len(v) > _MAX_RAW_LEN)):
            raise HTTPException(400, "record fields 형식이 올바르지 않습니다")
        clean_fields[k] = v
    return Record(line_number=line_number, kind=kind, fields=clean_fields, raw=raw_text)


def _str_list(value: Any, name: str, *, allow_empty: bool = True, max_items: int = _MAX_ITEMS) -> list[str]:
    if not isinstance(value, list) or len(value) > max_items or (not allow_empty and not value):
        raise HTTPException(400, f"{name} 형식이 올바르지 않습니다")
    if not all(isinstance(item, str) and len(item) <= _MAX_STR_LEN for item in value):
        raise HTTPException(400, f"{name} 항목은 {_MAX_STR_LEN}자 이하 문자열이어야 합니다")
    return value


@app.post("/api/analyze/upload")
async def analyze_upload(
    request: Request,
    log_file: UploadFile | None = File(None),
    packet_file: UploadFile | None = File(None),
    log_type: str = Form("sshd"),
    log_tz: str = Form("Asia/Seoul"),
    window_seconds: int = Form(5),
):
    if not log_file and not packet_file:
        raise HTTPException(400, "로그 파일 또는 패킷 파일을 선택해 주세요")
    if log_type not in ("sshd", "access", "evtx"):
        raise HTTPException(400, "log_type은 sshd, access, evtx 중 하나여야 합니다")
    if not 1 <= window_seconds <= 60:
        raise HTTPException(400, "window_seconds는 1~60 사이여야 합니다")
    _validate_tz(log_tz)
    settings = TimeSettings(log_tz=log_tz, sshd_year=datetime.now().year, window_seconds=window_seconds)
    paths: dict[str, Path] = {}
    names: dict[str, str] = {}
    total = 0
    try:
        for key, upload in (("log", log_file), ("packet", packet_file)):
            if upload is None:
                continue
            suffix = _safe_upload_suffix(upload.filename)
            names[key] = (Path(upload.filename).name if upload.filename else "") or f"uploaded_{key}{suffix}"
            temp = tempfile.NamedTemporaryFile(delete=False, prefix="elpa_", suffix=suffix)
            paths[key] = Path(temp.name)
            try:
                while chunk := await upload.read(65536):
                    total += len(chunk)
                    if total > MAX_FILE_BYTES:
                        raise HTTPException(413, "파일 크기가 10MB 제한을 넘었습니다")
                    temp.write(chunk)
            finally:
                temp.close()
        if log_file and (log_file.filename or "").lower().endswith(".evtx"):
            log_type = "evtx"
        try:
            if packet_file and log_file and log_type == "sshd":
                packets = read_pcap(str(paths["packet"])).records
                if packets and packets[0].fields.get("time"):
                    try:
                        year = datetime.fromtimestamp(float(packets[0].fields["time"]), timezone.utc).year
                        settings = TimeSettings(log_tz=log_tz, sshd_year=year, window_seconds=window_seconds)
                    except (ValueError, OverflowError, OSError):
                        pass
            data = _sources(
                paths.get("log"),
                paths.get("packet"),
                log_type,
                settings,
                log_name=names.get("log"),
                packet_name=names.get("packet"),
            )
        except (ValueError, OSError):
            raise HTTPException(400, "업로드한 파일을 분석할 수 없습니다")

        has_log_records = data.get("_logs") and len(data["_logs"]) > 0
        unsupported_log = _make_unsupported_log(
            paths["log"].read_bytes() if paths.get("log") else b"",
            log_type,
            has_log_records,
        )

        for key in ("_logs", "_packets", "_alerts", "_rules", "_settings", "_log_type"):
            del data[key]

        if unsupported_log is not None:
            data["unsupported_log"] = unsupported_log

        return data
    finally:
        for path in paths.values():
            path.unlink(missing_ok=True)
        for upload in (log_file, packet_file):
            if upload is not None:
                await upload.close()


def _get_record(record_id: str, scenario_id: str | None) -> tuple[Record, str, dict]:
    if not scenario_id:
        raise HTTPException(404, "시나리오 기록을 찾을 수 없습니다")
    data = _analyze_scenario(scenario_id)
    for source, records in (("log", data["_logs"]), ("packet", data["_packets"])):
        for record in records:
            if record_id in (f"{source}:{record.line_number}", str(record.line_number)):
                return record, source, data
    raise HTTPException(404, "기록을 찾을 수 없습니다")


def _dissect(record: Record, source: str):
    from elpa.dissector import dissect_record
    return {"record": asdict(record), "pieces": [_safe_data(item) for item in dissect_record(record)], "layer_help": _safe_data(build_layer_help(record, source))}


@app.get("/api/records/{record_id}/dissect")
def get_dissect(record_id: str, scenario_id: str | None = Query(None)):
    record, source, _ = _get_record(record_id, scenario_id)
    return _dissect(record, source)


@app.post("/api/records/dissect")
def post_dissect(body: dict):
    if body.get("scenario_id") is not None:
        scenario_id = body.get("scenario_id")
        record_id = body.get("record_id")
        if not isinstance(scenario_id, str) or not isinstance(record_id, str) or len(record_id) > _MAX_STR_LEN:
            raise HTTPException(400, "record 또는 유효한 scenario_id와 record_id가 필요합니다")
        record, source, _ = _get_record(record_id, scenario_id)
    else:
        if "record" not in body:
            raise HTTPException(400, "record 또는 유효한 scenario_id와 record_id가 필요합니다")
        record = _parse_record(body["record"])
        source = body.get("source", "log")
        if not isinstance(source, str) or source not in _ALLOWED_SOURCES:
            raise HTTPException(400, "source 형식이 올바르지 않습니다")
    return _dissect(record, source)


def _evidence(alert_id: str, scenario_id: str):
    data = _analyze_scenario(scenario_id)
    alert = next((item for index, item in enumerate(data["_alerts"], 1) if f"{item.rule_id}:{index}" == alert_id), None)
    if alert is None:
        raise HTTPException(404, "경고를 찾을 수 없습니다")
    rule = data["_rules"].get(alert.rule_id)
    steps = build_incident_lecture(alert, data["_logs"], rule=rule, packet_records=data["_packets"], log_kind=data["_log_type"], settings=data["_settings"])
    return {"alert": asdict(alert), "steps": [_safe_data(step) for step in steps]}


@app.get("/api/alerts/{alert_id}/evidence")
def get_evidence(alert_id: str, scenario_id: str = Query(...)):
    return _evidence(alert_id, scenario_id)


@app.post("/api/alerts/evidence")
def post_evidence(body: dict):
    alert_id = body.get("alert_id")
    scenario_id = body.get("scenario_id")
    if (
        not isinstance(alert_id, str) or not alert_id or len(alert_id) > _MAX_STR_LEN
        or not isinstance(scenario_id, str) or not scenario_id or len(scenario_id) > _MAX_STR_LEN
    ):
        raise HTTPException(400, "scenario_id와 alert_id가 필요합니다")
    return _evidence(alert_id, scenario_id)


@app.post("/api/query/translate")
def translate_query(body: dict):
    raw_filters = body.get("filters", [])
    if not isinstance(raw_filters, list) or len(raw_filters) > _MAX_ITEMS:
        raise HTTPException(400, "filters는 최대 64개 이하 목록이어야 합니다")
    conds = []
    for item in raw_filters:
        if not isinstance(item, dict):
            raise HTTPException(400, "각 필터에 field와 value가 필요합니다")
        field = item.get("field")
        op = item.get("op", "==")
        value = item.get("value")
        if (
            not isinstance(field, str) or not field or len(field) > _MAX_STR_LEN
            or not isinstance(op, str) or len(op) > 16
            or not isinstance(value, str) or len(value) > _MAX_STR_LEN
        ):
            raise HTTPException(400, "각 필터에 올바른 field와 value가 필요합니다")
        conds.append(FilterCond(field, op, value))
    filename = body.get("filename")
    if filename is not None and (not isinstance(filename, str) or len(filename) > _MAX_STR_LEN):
        raise HTTPException(400, "filename 형식이 올바르지 않습니다")
    selected_alert = body.get("selected_alert")
    if selected_alert is not None and (not isinstance(selected_alert, dict) or len(selected_alert) > _MAX_ITEMS):
        raise HTTPException(400, "selected_alert 형식이 올바르지 않습니다")
    selected_record = _parse_record(body["selected_record"]) if body.get("selected_record") is not None else None
    return translate_filter_query(
        conds,
        load_filters(),
        filename=filename or None,
        selected_record=selected_record,
        selected_alert=selected_alert,
    )


@app.get("/api/glossary")
def glossary():
    return load_glossary()


def _parse_export_rows(raw_rows: Any, columns: list[str]) -> list[dict[str, str]]:
    if not isinstance(raw_rows, list) or len(raw_rows) > _MAX_EXPORT_ROWS:
        raise HTTPException(400, f"rows는 최대 {_MAX_EXPORT_ROWS}개 이하 목록이어야 합니다")
    col_set = set(columns)
    cleaned: list[dict[str, str]] = []
    for row in raw_rows:
        if not isinstance(row, dict) or len(row) > _MAX_ITEMS:
            raise HTTPException(400, "rows 각 항목은 객체여야 합니다")
        clean_row: dict[str, str] = {}
        for k, v in row.items():
            if not isinstance(k, str) or len(k) > _MAX_STR_LEN:
                raise HTTPException(400, "row 키 형식이 올바르지 않습니다")
            if v is not None and not isinstance(v, (str, int, float, bool)):
                raise HTTPException(400, "row 값 형식이 올바르지 않습니다")
            text = "" if v is None else str(v)
            if len(text) > _MAX_CELL_LEN:
                raise HTTPException(400, f"row 값은 {_MAX_CELL_LEN}자 이하여야 합니다")
            if k in col_set:
                clean_row[k] = text
        cleaned.append(clean_row)
    return cleaned


def _parse_note_alerts(raw_alerts: Any) -> list[Alert]:
    if not isinstance(raw_alerts, list) or len(raw_alerts) > _MAX_ITEMS:
        raise HTTPException(400, f"alerts는 최대 {_MAX_ITEMS}개 이하 목록이어야 합니다")
    alerts: list[Alert] = []
    for item in raw_alerts:
        if not isinstance(item, dict) or len(item) > _MAX_ITEMS:
            raise HTTPException(400, "alerts 각 항목은 객체여야 합니다")
        msg = item.get("msg")
        if not isinstance(msg, str) or len(msg) > _MAX_STR_LEN * 2:
            raise HTTPException(400, "alert.msg 형식이 올바르지 않습니다")
        evidence_raw = item.get("evidence", [])
        if (
            not isinstance(evidence_raw, list)
            or len(evidence_raw) > _MAX_ITEMS
            or not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in evidence_raw)
        ):
            raise HTTPException(400, "alert.evidence 형식이 올바르지 않습니다")
        str_fields: dict[str, str] = {}
        for key, max_len in (
            ("rule_id", _MAX_STR_LEN),
            ("track_value", _MAX_STR_LEN),
            ("level", _MAX_STR_LEN),
            ("category", _MAX_STR_LEN),
            ("confidence", _MAX_STR_LEN),
            ("confidence_reason", _MAX_STR_LEN * 2),
        ):
            val = item.get(key, "")
            if val is None:
                val = ""
            if not isinstance(val, str) or len(val) > max_len:
                raise HTTPException(400, f"alert.{key} 형식이 올바르지 않습니다")
            str_fields[key] = val
        alerts.append(
            Alert(
                rule_id=str_fields["rule_id"],
                track_value=str_fields["track_value"],
                level=str_fields["level"],
                category=str_fields["category"],
                msg=msg,
                evidence=tuple(evidence_raw),
                confidence=str_fields["confidence"],
                confidence_reason=str_fields["confidence_reason"],
            )
        )
    return alerts


@app.post("/api/export/csv")
def export_csv(body: dict):
    source = body.get("source", "log")
    if source not in ("log", "packet", "conversation"):
        raise HTTPException(400, "source는 log, packet, conversation 중 하나여야 합니다")
    default_cols = (
        list(CONVERSATION_COLUMNS)
        if source == "conversation"
        else list(PACKET_COLUMNS)
        if source == "packet"
        else list(LOG_COLUMNS)
    )
    columns = (
        _str_list(body["columns"], "columns", allow_empty=False, max_items=_MAX_EXPORT_COLUMNS)
        if "columns" in body
        else default_cols
    )
    choice = ColumnChoice(source, tuple(columns))
    if "rows" in body and body["rows"] is not None:
        rows = _parse_export_rows(body["rows"], columns)
    else:
        data = _analyze_scenario(body.get("scenario_id", "ssh_repeated_fail"))
        if source == "conversation":
            items, kind = build_conversations(data["_packets"]), None
        elif source == "packet":
            items, kind = data["_packets"], "pcap"
        else:
            items, kind = data["_logs"], "sshd"
        rows = table_rows(items, choice, data["_settings"], kind_group=kind)
    return Response(
        to_csv(rows, choice),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="elpa-export.csv"'},
    )


@app.post("/api/export/note")
def export_note(body: dict):
    scenario_id = body.get("scenario_id")
    if scenario_id is not None:
        data = _analyze_scenario(scenario_id)
        file_names = [name for name in (data["log_name"], data["packet_name"]) if name]
        alerts = data["_alerts"]
    else:
        file_names = _str_list(body.get("file_names", []), "file_names")
        alerts = _parse_note_alerts(body.get("alerts", []))
    note = StudyNote(
        file_names=file_names,
        alerts=alerts,
        filters=_str_list(body.get("filters", []), "filters"),
        terms=_str_list(body.get("terms", []), "terms"),
        created_at=datetime.now().astimezone(),
    )
    return Response(
        render_note(note),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="elpa-study-note.md"'},
    )
