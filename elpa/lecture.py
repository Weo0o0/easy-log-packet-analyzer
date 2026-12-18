"""사건 흐름 강의: 경고 근거를 시간순 단계와 참조 사슬로 풀어 설명합니다."""

from __future__ import annotations

import bisect
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta

from elpa.layer_help import _esc
from elpa.models import Record
from elpa.rules import Alert, Rule
from elpa.timeline import TimePoint, TimeSettings, build_timeline, numbers_near

_NO_TIME = "시각 정보 없음"
_NO_PACKET = "연관 패킷 없음"
_NO_NEXT = "다음 확인 단계 없음"
_MAX_SUMMARY = 160
_BOX_STYLE = (
    "background:#0E1117; color:#FAFAFA; border:1px solid #38BDF8; "
    "border-radius:8px; padding:12px; margin:8px 0; overflow-wrap:anywhere;"
)


@dataclass(frozen=True)
class LectureStep:
    index: int
    total: int
    when: datetime | None
    when_text: str
    number: int
    summary: str
    explanation: str
    related_packets: list[int]
    chain: list[str]


def _fields(record: object) -> dict:
    fields = getattr(record, "fields", None)
    return fields if isinstance(fields, dict) else {}


def _when_text(when: datetime | None) -> str:
    if not isinstance(when, datetime):
        return _NO_TIME
    try:
        return when.isoformat(timespec="seconds")
    except (TypeError, ValueError):
        return str(when)


def _sort_key(point: TimePoint) -> tuple[bool, float]:
    if not isinstance(point.when, datetime):
        return (True, 0.0)
    try:
        return (False, point.when.timestamp())
    except (OSError, OverflowError, TypeError, ValueError):
        return (True, 0.0)


def _summary(record: Record, is_packet: bool) -> str:
    fields = _fields(record)
    number = getattr(record, "line_number", 0)
    if is_packet:
        parts = [str(fields[key]) for key in ("summary", "protocol", "src", "dst") if fields.get(key)]
        core = " / ".join(parts) or str(getattr(record, "kind", "") or "패킷")
    elif getattr(record, "raw", ""):
        core = str(record.raw)
    else:
        core = " ".join(f"{key}={value}" for key, value in fields.items() if value is not None)
        if not core:
            core = str(getattr(record, "kind", "") or "기록")
    return f"#{number} {core}"


def _explanation(
    pos: int, total: int, when_text: str, record: Record | None, is_packet: bool
) -> str:
    lead = f"{pos}번째 근거({total}개 중)예요."
    phrase = f"{when_text}에" if when_text != _NO_TIME else "시각은 알 수 없지만"
    if record is None:
        what = "이 경고에는 보여 줄 근거 기록이 없어요."
    elif is_packet:
        what = (
            "새 연결을 시도한 패킷이에요."
            if _fields(record).get("flags") == "S"
            else "네트워크 패킷이에요."
        )
    else:
        kind = str(getattr(record, "kind", "") or "")
        if "실패" in kind:
            what = "같은 출발지에서 로그인이 실패한 기록이에요."
        elif "성공" in kind:
            what = "로그인에 성공한 기록이에요."
        elif "없는 사용자" in kind:
            what = "없는 사용자 이름으로 로그인을 시도한 기록이에요."
        else:
            what = f"'{kind}' 기록이에요."
    return f"{lead} {phrase} {what}"


def _chain(
    alert: Alert,
    rule: Rule | None,
    record: Record | None,
    number: int,
    is_packet: bool,
    related: list[int],
) -> list[str]:
    fields = _fields(record)
    src = (
        getattr(alert, "track_value", "")
        or fields.get("srcip")
        or fields.get("src")
        or "출발지 정보 없음"
    )
    if record is None:
        evidence = "근거 없음"
    else:
        kind = str(getattr(record, "kind", "") or "기록")
        evidence = f"{kind} 근거 {'패킷' if is_packet else '줄'} #{number}"
    packets = ", ".join(f"#{n}" for n in related) if related else _NO_PACKET
    msg = (
        getattr(alert, "msg", "")
        or (getattr(rule, "msg", "") if rule is not None else "")
        or "규칙 정보 없음"
    )
    next_steps = (
        (getattr(rule, "next_steps", "") if rule is not None else "")
        or getattr(alert, "next_steps", "")
        or _NO_NEXT
    )
    return [
        f"출발지 {src}",
        evidence,
        packets,
        f"걸린 규칙: {msg}",
        f"다음 확인: {next_steps}",
    ]


def _empty_step(alert: Alert, rule: Rule | None) -> LectureStep:
    return LectureStep(
        index=1,
        total=1,
        when=None,
        when_text=_NO_TIME,
        number=0,
        summary="근거 없음",
        explanation="이 경고에는 근거 줄이 없어 보여 줄 단계가 없어요.",
        related_packets=[],
        chain=_chain(alert, rule, None, 0, False, []),
    )


_PACKET_TIMELINE_CACHE: OrderedDict[
    tuple[int, TimeSettings], tuple[list[Record], list[TimePoint]]
] = OrderedDict()
_PACKET_TIMELINE_CACHE_LIMIT = 4


def _packet_timeline(packet_records: list[Record], settings: TimeSettings) -> list[TimePoint]:
    key = (id(packet_records), settings)
    cached = _PACKET_TIMELINE_CACHE.get(key)
    if cached is not None and cached[0] is packet_records:
        _PACKET_TIMELINE_CACHE.move_to_end(key)
        return cached[1]
    try:
        points = build_timeline(list(packet_records), "pcap", settings)
    except (TypeError, ValueError, OverflowError):
        points = []
    _PACKET_TIMELINE_CACHE[key] = (packet_records, points)
    _PACKET_TIMELINE_CACHE.move_to_end(key)
    if len(_PACKET_TIMELINE_CACHE) > _PACKET_TIMELINE_CACHE_LIMIT:
        _PACKET_TIMELINE_CACHE.popitem(last=False)
    return points


def build_incident_lecture(
    alert: Alert,
    records: list[Record],
    *,
    rule: Rule | None = None,
    packet_records: list[Record] | None = None,
    log_kind: str = "sshd",
    settings: TimeSettings | None = None,
) -> list[LectureStep]:
    """경고 근거를 시간순으로 정렬해 단계별 사건 흐름 강의를 만듭니다."""
    active = settings if isinstance(settings, TimeSettings) else TimeSettings()
    is_packet = log_kind == "pcap"

    by_number: dict[int, Record] = {}
    for rec in records or ():
        number = getattr(rec, "line_number", None)
        if isinstance(number, int) and not isinstance(number, bool):
            by_number[number] = rec

    evidence = getattr(alert, "evidence", ())
    if not isinstance(evidence, (list, tuple)):
        evidence = ()
    picked = [
        (number, by_number[number])
        for number in evidence
        if isinstance(number, int) and not isinstance(number, bool) and number in by_number
    ]

    points = build_timeline([rec for _, rec in picked], log_kind, active) if picked else []
    ordered = sorted(zip(points, (rec for _, rec in picked)), key=lambda pair: _sort_key(pair[0]))

    packet_points = _packet_timeline(packet_records, active) if packet_records else []
    window = getattr(active, "window_seconds", 5)
    if not isinstance(window, int) or isinstance(window, bool):
        window = 5

    valid_packet_points = [p for p in packet_points if p.when is not None]
    valid_packet_points.sort(key=lambda p: p.when.timestamp() if isinstance(p.when, datetime) else float("inf"))
    sorted_packet_times = [p.when for p in valid_packet_points]
    sorted_packet_numbers = [p.number for p in valid_packet_points]

    steps: list[LectureStep] = []
    for pos, (point, rec) in enumerate(ordered, start=1):
        when = point.when if isinstance(point.when, datetime) else None
        when_text = _when_text(when)
        related: list[int] = []
        if is_packet:
            related = [point.number]
        elif when is not None and sorted_packet_times:
            try:
                low = when - timedelta(seconds=window)
                high = when + timedelta(seconds=window)
                left = bisect.bisect_left(sorted_packet_times, low)
                right = bisect.bisect_right(sorted_packet_times, high)
                related = sorted(sorted_packet_numbers[left:right])
            except (OSError, OverflowError, TypeError, ValueError):
                related = sorted(numbers_near(packet_points, when, window))
        elif packet_points and when is not None:
            try:
                related = sorted(numbers_near(packet_points, when, window))
            except (OSError, OverflowError, TypeError, ValueError):
                related = []
        steps.append(
            LectureStep(
                index=pos,
                total=len(ordered),
                when=when,
                when_text=when_text,
                number=point.number,
                summary=_summary(rec, is_packet),
                explanation=_explanation(pos, len(ordered), when_text, rec, is_packet),
                related_packets=related,
                chain=_chain(alert, rule, rec, point.number, is_packet, related),
            )
        )

    if not steps:
        steps.append(_empty_step(alert, rule))
    return steps


def _clip(text: object) -> str:
    value = str(text)
    return value if len(value) <= _MAX_SUMMARY else value[: _MAX_SUMMARY - 1] + "…"


def render_lecture_step_html(step: LectureStep, total: int | None = None) -> str:
    """한 단계를 어두운 테마의 안전한 HTML 카드로 렌더링합니다."""
    shown_total = total if isinstance(total, int) and total > 0 else step.total
    packets = (
        ", ".join(f"#{number}" for number in step.related_packets)
        if step.related_packets
        else _NO_PACKET
    )
    chain = " → ".join(_esc(item) for item in step.chain)
    return "\n".join(
        [
            f'<div class="elpa-lecture-step" style="{_BOX_STYLE}">',
            '<div class="elpa-lecture-head">'
            f'<span class="elpa-lecture-counter" style="color:#38BDF8; font-weight:700;">STEP {_esc(step.index)}/{_esc(shown_total)}</span> '
            f'<span class="elpa-lecture-time" style="color:#94A3B8;">{_esc(step.when_text)}</span>'
            "</div>",
            f'<div class="elpa-lecture-summary" style="margin-top:8px;">{_esc(_clip(step.summary))}</div>',
            f'<div class="elpa-lecture-explanation" style="margin-top:6px;">{_esc(step.explanation)}</div>',
            f'<div class="elpa-lecture-packets" style="margin-top:6px;">연관 패킷: {_esc(packets)}</div>',
            f'<div class="elpa-lecture-chain" style="margin-top:6px; color:#38BDF8;">{chain}</div>',
            "</div>",
        ]
    )


def render_lecture_empty_html() -> str:
    """강의할 근거가 없을 때 보여 줄 안내 카드입니다."""
    return (
        f'<div class="elpa-lecture-empty" style="{_BOX_STYLE}">'
        "이 경고를 설명할 근거가 없어요. 근거가 있는 다른 경고를 선택해 보세요."
        "</div>"
    )
