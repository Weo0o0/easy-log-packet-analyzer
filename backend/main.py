from __future__ import annotations

import importlib
import os
import tempfile
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from elpa import build_conversations, read_pcap, read_text_log
from elpa.export import (
    CONVERSATION_COLUMNS,
    LOG_COLUMNS,
    PACKET_COLUMNS,
    ColumnChoice,
    table_rows,
    to_csv,
)
from elpa.filters import FilterCond, load_filters, to_awk, to_tshark, to_wireshark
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
app = FastAPI(title="ELPA API")
_origins = [origin.strip() for origin in os.getenv(
    "ELPA_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
).split(",") if origin.strip() and origin.strip() != "*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def reject_oversize_upload(request: Request, call_next):
    length = request.headers.get("content-length", "")
    if request.url.path == "/api/analyze/upload" and length.isdigit() and int(length) > MAX_FILE_BYTES:
        return Response("파일 크기가 10MB 제한을 넘었습니다", status_code=413)
    return await call_next(request)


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


def _sources(log_path: Path | None, packet_path: Path | None, log_type: str, settings: TimeSettings):
    log_result = read_text_log(str(log_path), log_type) if log_path else None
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
        verdict.attach_verdicts(alerts, logs, conversations)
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
        "log_name": log_path.name if log_path else None,
        "packet_name": packet_path.name if packet_path else None,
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
    if scenario_id not in options:
        raise HTTPException(404, "시나리오를 찾을 수 없습니다")
    log, packet = options[scenario_id]
    if scenario_id == "ssh_repeated_fail" and (not packet or not packet.is_file()):
        packet = EXAMPLES / "dns_query_answer" / "dns_query_answer.pcap"
    return (log if log and log.is_file() else None, packet if packet and packet.is_file() else None)


def _analyze_scenario(scenario_id: str, log_tz: str = "Asia/Seoul", window_seconds: int = 5):
    log_path, packet_path = _scenario_paths(scenario_id)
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
def analyze_scenario(scenario_id: str):
    data = _analyze_scenario(scenario_id)
    for key in ("_logs", "_packets", "_alerts", "_rules", "_settings", "_log_type"):
        del data[key]
    return data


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
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_FILE_BYTES:
        raise HTTPException(413, "파일 크기가 10MB 제한을 넘었습니다")
    if log_type not in ("sshd", "access"):
        raise HTTPException(400, "log_type은 sshd 또는 access여야 합니다")
    settings = TimeSettings(log_tz=log_tz, sshd_year=datetime.now().year, window_seconds=window_seconds)
    paths: dict[str, Path] = {}
    try:
        for key, upload in (("log", log_file), ("packet", packet_file)):
            if upload is None:
                continue
            suffix = Path(upload.filename or "").suffix.lower()
            suffix = suffix if suffix in {".log", ".txt", ".pcap", ".pcapng", ".evtx"} else ".dat"
            temp = tempfile.NamedTemporaryFile(delete=False, prefix="elpa_", suffix=suffix)
            paths[key] = Path(temp.name)
            total = 0
            try:
                while chunk := await upload.read(65536):
                    total += len(chunk)
                    if total > MAX_FILE_BYTES:
                        raise HTTPException(413, "파일 크기가 10MB 제한을 넘었습니다")
                    temp.write(chunk)
            finally:
                temp.close()
        if packet_file and log_file and log_type == "sshd":
            packets = read_pcap(str(paths["packet"])).records
            if packets and packets[0].fields.get("time"):
                settings = TimeSettings(log_tz=log_tz, sshd_year=datetime.fromtimestamp(float(packets[0].fields["time"]), timezone.utc).year, window_seconds=window_seconds)
        data = _sources(paths.get("log"), paths.get("packet"), log_type, settings)
        for key in ("_logs", "_packets", "_alerts", "_rules", "_settings", "_log_type"):
            del data[key]
        return data
    finally:
        for path in paths.values():
            path.unlink(missing_ok=True)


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
    if body.get("scenario_id"):
        record, source, _ = _get_record(str(body.get("record_id", "")), body["scenario_id"])
    else:
        try:
            record = Record(**body["record"])
        except (KeyError, TypeError):
            raise HTTPException(400, "record 또는 유효한 scenario_id와 record_id가 필요합니다")
        source = body.get("source", "log")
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
    try:
        return _evidence(str(body["alert_id"]), str(body["scenario_id"]))
    except KeyError:
        raise HTTPException(400, "scenario_id와 alert_id가 필요합니다")


@app.post("/api/query/translate")
def translate_query(body: dict):
    raw_filters = body.get("filters", [])
    if not isinstance(raw_filters, list):
        raise HTTPException(400, "filters는 목록이어야 합니다")
    conds = []
    for item in raw_filters:
        try:
            conds.append(FilterCond(str(item["field"]), str(item.get("op", "==")), str(item["value"])))
        except (KeyError, TypeError):
            raise HTTPException(400, "각 필터에 field와 value가 필요합니다")
    table = load_filters()
    filename = str(body.get("filename", ""))
    wireshark = to_wireshark(conds, table)
    alert = body.get("selected_alert") or {}
    return {
        "wireshark": wireshark,
        "tshark": to_tshark(conds, table, filename),
        "awk": to_awk(conds, table, filename),
        "suricata": alert.get("suricata_example") if isinstance(alert, dict) else None,
        "reason": "지원하는 필드와 값만 명령으로 옮깁니다." if wireshark else "이 필터는 안전하게 번역할 수 없습니다.",
    }


@app.get("/api/glossary")
def glossary():
    return load_glossary()


@app.post("/api/export/csv")
def export_csv(body: dict):
    data = _analyze_scenario(body.get("scenario_id", "ssh_repeated_fail"))
    source = body.get("source", "log")
    if source == "conversation":
        items, columns = build_conversations(data["_packets"]), body.get("columns", list(CONVERSATION_COLUMNS))
        kind = None
    elif source == "packet":
        items, columns, kind = data["_packets"], body.get("columns", list(PACKET_COLUMNS)), "pcap"
    else:
        items, columns, kind = data["_logs"], body.get("columns", list(LOG_COLUMNS)), "sshd"
    choice = ColumnChoice(source, tuple(columns))
    rows = table_rows(items, choice, data["_settings"], kind_group=kind)
    return Response(to_csv(rows, choice), media_type="text/csv; charset=utf-8")


@app.post("/api/export/note")
def export_note(body: dict):
    data = _analyze_scenario(body.get("scenario_id", "ssh_repeated_fail"))
    alerts = data["_alerts"]
    note = StudyNote(
        file_names=[name for name in (data["log_name"], data["packet_name"]) if name],
        alerts=alerts,
        filters=[str(item) for item in body.get("filters", [])],
        terms=[str(item) for item in body.get("terms", [])],
        created_at=datetime.now().astimezone(),
    )
    return Response(render_note(note), media_type="text/markdown; charset=utf-8")
