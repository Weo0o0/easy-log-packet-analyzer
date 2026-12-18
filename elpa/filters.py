"""Step 6: record filtering and Wireshark/tshark/awk command translation."""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from elpa.limits import open_checked, read_bounded
from elpa.models import Record

_FILTERS_PATH = Path(__file__).resolve().parents[1] / "filters.yaml"
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:-]+$")
_SAFE_AWK_COL = re.compile(r"^\$[1-9]\d*$")
_SAFE_WS_EXPR = re.compile(r"^[A-Za-z0-9._:=&|!()<> -]+$")


@dataclass(frozen=True)
class FilterCond:
    field: str
    op: str
    value: str


def load_filters(
    path: str | Path = _FILTERS_PATH, notices: list[str] | None = None
) -> dict:
    """Load filters.yaml via yaml.safe_load; return {} on missing or invalid file."""
    try:
        with open_checked(str(path)) as f:
            raw = read_bounded(f).decode("utf-8")
        data = yaml.safe_load(raw)
    except (OSError, ValueError, UnicodeDecodeError, yaml.YAMLError):
        if notices is not None:
            notices.append("filters.yaml을 읽지 못해 번역 표를 비웠습니다")
        return {}

    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, dict) for k, v in data.items()
    ):
        if notices is not None:
            notices.append("filters.yaml 형식이 올바르지 않아 번역 표를 비웠습니다")
        return {}
    return data


def _matches_cond(record: Record, cond: FilterCond) -> bool:
    if cond.op != "==":
        return False
    if cond.field == "port":
        return (
            record.fields.get("sport") == cond.value
            or record.fields.get("dport") == cond.value
        )
    if cond.field == "kind":
        return (record.fields.get("kind") or record.kind) == cond.value
    if cond.field == "protocol":
        val = record.fields.get("protocol")
        return val is not None and val.lower() == cond.value.lower()
    return record.fields.get(cond.field) == cond.value


def apply_filters(
    records: list[Record], conds: list[FilterCond]
) -> list[Record]:
    """Filter records by AND-combining conditions, preserving original order."""
    if not conds:
        return list(records)
    return [
        record
        for record in records
        if all(_matches_cond(record, cond) for cond in conds)
    ]


def to_wireshark(conds: list[FilterCond], table: dict) -> str | None:
    """Translate conditions into a Wireshark display filter string, or None."""
    if not conds or not isinstance(table, dict):
        return None
    parts: list[str] = []
    for cond in conds:
        if cond.op != "==" or not _SAFE_VALUE.match(cond.value):
            return None
        entry = table.get(cond.field)
        if not isinstance(entry, dict):
            return None
        template = entry.get("wireshark")
        if not isinstance(template, str) or not template:
            return None
        val = cond.value.lower() if cond.field == "protocol" else cond.value
        if ":" in val:
            template = template.replace("ip.src", "ipv6.src").replace(
                "ip.dst", "ipv6.dst"
            )
        part = template.replace("{v}", val)
        parts.append(f"({part})" if len(conds) > 1 and "||" in part else part)
    return " && ".join(parts)


def to_tshark(
    conds: list[FilterCond], table: dict, filename: str
) -> str | None:
    """Build a display-only tshark command string, or None if untranslatable."""
    if not filename or "\x00" in filename:
        return None
    ws = to_wireshark(conds, table)
    if ws is None:
        return None
    return f'tshark -r {shlex.quote(filename)} -Y "{ws}"'


def to_awk(
    conds: list[FilterCond], table: dict, filename: str
) -> str | None:
    """Build a display-only awk command string for access.log, or None."""
    if not conds or not isinstance(table, dict) or not filename or "\x00" in filename:
        return None
    parts: list[str] = []
    for cond in conds:
        if cond.op != "==" or not _SAFE_VALUE.match(cond.value):
            return None
        entry = table.get(cond.field)
        if not isinstance(entry, dict):
            return None
        col = entry.get("awk")
        if not isinstance(col, str) or not _SAFE_AWK_COL.match(col):
            return None
        parts.append(f'{col} == "{cond.value}"')
    expr = " && ".join(parts)
    return f"awk '{expr}' {shlex.quote(filename)}"


def _alert_str(alert: object | None, attr: str) -> str | None:
    if alert is None:
        return None
    val = alert.get(attr) if isinstance(alert, dict) else getattr(alert, attr, None)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _conds_untranslatable_reason(conds: Sequence[FilterCond], table: dict) -> str:
    if not isinstance(table, dict) or not table:
        return "번역 표가 비어 있어 명령으로 바꿀 수 없어요"
    for cond in conds:
        if cond.op != "==":
            return "지원하지 않는 비교 연산자라 명령으로 바꿀 수 없어요"
        if not _SAFE_VALUE.match(cond.value):
            return "필터 값에 허용되지 않은 문자가 있어 명령으로 바꿀 수 없어요"
    return "이 열은 Wireshark 필터로 바꿀 수 없어요"


def translate_query(
    conds: Sequence[FilterCond],
    table: dict,
    *,
    filename: str | None = None,
    selected_record: Record | None = None,
    selected_alert: object | None = None,
) -> dict[str, str | None]:
    """Translate conditions (or fallback alert/record) into CLI filter commands."""
    cond_list = list(conds) if conds else []
    suricata = _alert_str(selected_alert, "suricata_example")
    bad_filename = bool(filename) and "\x00" in filename

    if cond_list:
        ws = to_wireshark(cond_list, table)
        tshark = to_tshark(cond_list, table, filename) if filename else None
        awk = to_awk(cond_list, table, filename) if filename else None
        reason: str | None = None
        if ws is None:
            reason = _conds_untranslatable_reason(cond_list, table)
        elif bad_filename:
            reason = "파일 이름에 허용되지 않은 문자가 있어 명령으로 바꿀 수 없어요"
        return {
            "wireshark": ws,
            "tshark": tshark,
            "awk": awk,
            "suricata": suricata,
            "reason": reason,
        }

    if selected_alert is not None:
        raw_ws = _alert_str(selected_alert, "wireshark_filter")
        if raw_ws is not None:
            if "{track}" in raw_ws:
                track = _alert_str(selected_alert, "track_value")
                if track and _SAFE_VALUE.match(track):
                    raw_ws = raw_ws.replace("{track}", track)
                else:
                    return {
                        "wireshark": None,
                        "tshark": None,
                        "awk": None,
                        "suricata": suricata,
                        "reason": "경고 필터에 허용되지 않은 문자가 있어 명령으로 바꿀 수 없어요",
                    }
            if not _SAFE_WS_EXPR.match(raw_ws):
                return {
                    "wireshark": None,
                    "tshark": None,
                    "awk": None,
                    "suricata": suricata,
                    "reason": "경고 필터에 허용되지 않은 문자가 있어 명령으로 바꿀 수 없어요",
                }
            tshark = (
                f'tshark -r {shlex.quote(filename)} -Y "{raw_ws}"'
                if filename and not bad_filename
                else None
            )
            reason = (
                "파일 이름에 허용되지 않은 문자가 있어 명령으로 바꿀 수 없어요"
                if bad_filename
                else None
            )
            return {
                "wireshark": raw_ws,
                "tshark": tshark,
                "awk": None,
                "suricata": suricata,
                "reason": reason,
            }
        if suricata is not None and selected_record is None:
            return {
                "wireshark": None,
                "tshark": None,
                "awk": None,
                "suricata": suricata,
                "reason": "이 경고에는 Wireshark 필터가 없어요",
            }

    if selected_record is not None:
        ip_field: str | None = None
        ip_val: str | None = None
        for candidate in ("srcip", "src"):
            val = selected_record.fields.get(candidate)
            if isinstance(val, str) and val.strip():
                ip_field = candidate
                ip_val = val.strip()
                break
        if ip_field is None or ip_val is None:
            return {
                "wireshark": None,
                "tshark": None,
                "awk": None,
                "suricata": suricata,
                "reason": "선택한 줄에 출발지 IP가 없어 필터를 만들 수 없어요",
            }
        rec_conds = [FilterCond(ip_field, "==", ip_val)]
        ws = to_wireshark(rec_conds, table)
        tshark = to_tshark(rec_conds, table, filename) if filename else None
        awk = (
            to_awk(rec_conds, table, filename)
            if filename and selected_record.kind == "access.log"
            else None
        )
        reason = None
        if ws is None:
            reason = _conds_untranslatable_reason(rec_conds, table)
        elif bad_filename:
            reason = "파일 이름에 허용되지 않은 문자가 있어 명령으로 바꿀 수 없어요"
        return {
            "wireshark": ws,
            "tshark": tshark,
            "awk": awk,
            "suricata": suricata,
            "reason": reason,
        }

    return {
        "wireshark": None,
        "tshark": None,
        "awk": None,
        "suricata": suricata,
        "reason": "적용된 필터나 선택한 항목이 없어요",
    }
