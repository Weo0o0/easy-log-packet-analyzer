from __future__ import annotations

import re
from dataclasses import dataclass

from elpa.layer_help import _esc
from elpa.models import Record

_MAX_RAW = 2000
_CIRCLED = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"
_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")
_SSHD_HOST = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+sshd\[\d+\]:)")
_ACCESS_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\S+)'
)


@dataclass(frozen=True)
class Piece:
    number: int
    label: str
    text: str
    explanation: str


def _num(n: int) -> str:
    return _CIRCLED[n - 1] if 1 <= n <= len(_CIRCLED) else f"({n})"


def _clip(text: str, limit: int = _MAX_RAW) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _add(pieces: list[Piece], label: str, text: object, explanation: str) -> None:
    if text is None:
        return
    s = str(text)
    if s == "":
        return
    pieces.append(Piece(number=len(pieces) + 1, label=label, text=s, explanation=explanation))


def _find_in_order(raw: str, texts: list[str]) -> list[int] | None:
    pos = 0
    out: list[int] = []
    for t in texts:
        if not t:
            return None
        i = raw.find(t, pos)
        if i < 0:
            return None
        out.append(i)
        pos = i + len(t)
    return out


def _dissect_sshd(record: Record) -> list[Piece]:
    raw = record.raw or ""
    fields = record.fields or {}
    pieces: list[Piece] = []

    ts = None
    m = _SYSLOG_TS.search(raw)
    if m:
        ts = m.group(1)
    if ts:
        _add(pieces, "시각", ts, "언제 일어난 일인지 나타내는 시간이에요.")

    host = None
    m = _SSHD_HOST.search(raw)
    if m:
        host = m.group(1)
        host_part = host[len(ts) + 1 :] if ts and host.startswith(ts + " ") else host
        _add(pieces, "호스트/프로그램", host_part, "어느 컴퓨터의 어떤 프로그램(sshd) 기록인지예요.")

    user = fields.get("user")
    srcip = fields.get("srcip")
    srcport = fields.get("srcport")

    if record.kind == "sshd 실패":
        outcome = "실패한 비밀번호 로그인 시도"
        if fields.get("invalid"):
            outcome = "없는 사용자 이름으로 실패한 비밀번호 로그인 시도"
        outcome_text = "Failed password for invalid user" if fields.get("invalid") else "Failed password for"
        if outcome_text not in raw:
            outcome_text = "Failed password for" if "Failed password for" in raw else outcome
        _add(pieces, "무슨 일", outcome_text, f"무슨 일이 있었는지예요. 여기서는 {outcome}예요.")
        _add(pieces, "사용자", user, "로그인을 시도한 사용자 이름이에요.")
        _add(pieces, "출발지 IP", srcip, "어느 IP 주소에서 접속을 시도했는지예요.")
        _add(pieces, "포트", srcport, "접속에 사용한 출발지 포트 번호예요.")
    elif record.kind == "sshd 성공":
        outcome_text = "Accepted password for" if "Accepted password for" in raw else "Accepted password for"
        _add(pieces, "무슨 일", outcome_text, "무슨 일이 있었는지예요. 여기서는 비밀번호 로그인이 성공했어요.")
        _add(pieces, "사용자", user, "로그인한 사용자 이름이에요.")
        _add(pieces, "출발지 IP", srcip, "어느 IP 주소에서 접속했는지예요.")
        _add(pieces, "포트", srcport, "접속에 사용한 출발지 포트 번호예요.")
    elif record.kind == "sshd 없는 사용자":
        outcome_text = "Invalid user" if "Invalid user" in raw else "Invalid user"
        _add(pieces, "무슨 일", outcome_text, "무슨 일이 있었는지예요. 여기서는 없는 사용자 이름으로 접속을 시도했어요.")
        _add(pieces, "사용자", user, "시도된 사용자 이름이에요.")
        _add(pieces, "출발지 IP", srcip, "어느 IP 주소에서 접속을 시도했는지예요.")
    else:
        msg = fields.get("message")
        if msg:
            _add(pieces, "무슨 일", msg, "sshd가 남긴 기타 메시지 내용이에요.")
        elif raw:
            body = raw
            if host and raw.startswith(host):
                body = raw[len(host) :].strip()
            if body:
                _add(pieces, "무슨 일", body, "sshd가 남긴 기타 메시지 내용이에요.")
        if user:
            _add(pieces, "사용자", user, "관련된 사용자 이름이에요.")
        if srcip:
            _add(pieces, "출발지 IP", srcip, "관련된 IP 주소예요.")
        if srcport:
            _add(pieces, "포트", srcport, "관련된 포트 번호예요.")
    return pieces


def _dissect_access(record: Record) -> list[Piece]:
    raw = record.raw or ""
    fields = record.fields or {}
    # prefer raw match so pieces point to actual text
    m = _ACCESS_RE.search(raw)
    if m:
        srcip, time_s, method, path, status, size = m.groups()
    else:
        srcip = fields.get("srcip")
        time_s = fields.get("time")
        method = fields.get("method")
        path = fields.get("path")
        status = fields.get("status")
        size = fields.get("bytes")
    pieces: list[Piece] = []
    _add(pieces, "출발지 IP", srcip, "어느 IP 주소에서 요청했는지예요.")
    _add(pieces, "시각", time_s, "언제 요청했는지 나타내는 시간이에요.")
    _add(pieces, "요청 방법", method, "어떤 방식으로 요청했는지예요. 예: GET은 가져오기예요.")
    _add(pieces, "요청 경로", path, "서버의 어느 주소(경로)를 요청했는지예요.")
    _add(pieces, "응답 상태", status, "서버가 어떤 결과로 답했는지 나타내는 숫자 코드예요.")
    _add(pieces, "크기", size, "응답으로 보낸 데이터 크기(바이트)예요.")
    return pieces


_EVTX_ORDER = [
    ("time", "시각", "언제 일어난 일인지 나타내는 시간이에요."),
    ("EventID", "이벤트 ID", "어떤 종류의 이벤트인지 구분하는 번호예요."),
    ("TargetUserName", "대상 사용자", "이벤트와 관련된 사용자 이름이에요."),
    ("IpAddress", "IP 주소", "이벤트에 기록된 IP 주소예요."),
]


def _dissect_evtx(record: Record) -> list[Piece]:
    fields = record.fields or {}
    pieces: list[Piece] = []
    seen: set[str] = set()
    for key, label, explanation in _EVTX_ORDER:
        if key in fields:
            seen.add(key)
            _add(pieces, label, fields.get(key), explanation)
    # any other non-empty fields
    for key, val in fields.items():
        if key in seen:
            continue
        _add(pieces, key, val, f"{key} 필드 값이에요.")
    return pieces


_PACKET_ORDER = [
    ("time", "시각", "패킷이 잡힌 시간이에요."),
    ("src", "출발지", "패킷을 보낸 쪽 주소예요."),
    ("dst", "목적지", "패킷이 도착할 쪽 주소예요."),
    ("sport", "출발 포트", "보낸 쪽이 사용한 포트 번호예요."),
    ("dport", "목적 포트", "받는 쪽의 포트 번호예요. 어떤 서비스인지 짐작할 수 있어요."),
    ("protocol", "프로토콜", "어떤 통신 규칙/종류인지예요."),
    ("transport", "전송 방식", "전송 계층 방식이에요. 예: TCP, UDP."),
    ("flags", "플래그", "TCP 연결 상태를 나타내는 표시예요."),
    ("length", "길이", "패킷 크기(바이트)예요."),
    ("summary", "요약", "패킷이 어떤 계층들로 이루어져 있는지 요약이에요."),
]


def _dissect_packet(record: Record) -> list[Piece]:
    fields = record.fields or {}
    pieces: list[Piece] = []
    seen: set[str] = set()
    for key, label, explanation in _PACKET_ORDER:
        if key in fields:
            seen.add(key)
            _add(pieces, label, fields.get(key), explanation)
    for key, val in fields.items():
        if key in seen:
            continue
        _add(pieces, key, val, f"{key} 필드 값이에요.")
    return pieces


def _dissect_generic(record: Record) -> list[Piece]:
    fields = record.fields or {}
    pieces: list[Piece] = []
    for key, val in fields.items():
        _add(pieces, str(key), val, f"{key} 값이에요.")
    if not pieces:
        raw = record.raw or ""
        if raw:
            _add(pieces, "원문", raw, "원문 전체예요.")
    return pieces


def dissect_record(record: Record) -> list[Piece]:
    """한 줄/레코드를 ①②③... 조각으로 나눕니다. 어떤 입력에서도 예외를 내지 않습니다."""
    try:
        kind = record.kind or ""
        if kind.startswith("sshd") or kind in {"sshd 실패", "sshd 성공", "sshd 없는 사용자", "sshd"}:
            pieces = _dissect_sshd(record)
        elif kind == "access.log":
            pieces = _dissect_access(record)
        elif kind == "evtx":
            pieces = _dissect_evtx(record)
        elif kind in ("DNS", "TCP", "UDP", "IP", "IPv6", "Ethernet", "Raw"):
            pieces = _dissect_packet(record)
        else:
            # Heuristic: packet-like if it has transport/summary and raw is just a number
            fields = record.fields or {}
            raw = (record.raw or "").strip()
            if ("summary" in fields or "transport" in fields) and (raw.isdigit() or raw == ""):
                pieces = _dissect_packet(record)
            elif fields.get("method") and fields.get("status") and fields.get("path"):
                pieces = _dissect_access(record)
            elif kind:
                pieces = _dissect_generic(record)
            else:
                pieces = _dissect_generic(record)
        # renumber defensively
        return [Piece(number=i + 1, label=p.label, text=p.text, explanation=p.explanation) for i, p in enumerate(pieces)]
    except Exception:
        # never die
        try:
            raw = record.raw or ""
            if raw:
                return [Piece(number=1, label="원문", text=str(raw), explanation="원문 전체예요.")]
        except Exception:
            return []
        return []


def _render_raw_with_badges(raw: str, pieces: list[Piece]) -> str | None:
    """Return HTML for raw text with circled badges inserted at piece positions, or None if not mappable."""
    if not raw:
        return None
    # only attempt when pieces have texts that appear in order in raw
    texts = [p.text for p in pieces]
    positions = _find_in_order(raw, texts)
    if positions is None:
        return None
    # build by walking raw and inserting badge before each match
    out: list[str] = []
    cur = 0
    for p, pos in zip(pieces, positions):
        if pos < cur:
            return None
        # emit text before
        if pos > cur:
            out.append(_esc(raw[cur:pos]))
        out.append(
            f'<span class="elpa-dissect-badge">{_esc(_num(p.number))}</span>'
        )
        out.append(_esc(p.text))
        cur = pos + len(p.text)
    if cur < len(raw):
        out.append(_esc(raw[cur:]))
    return "".join(out)


def render_dissector_html(record: Record) -> str:
    """'로그/패킷 한 줄 해부실' HTML. 어떤 입력에서도 예외를 내지 않습니다."""
    try:
        pieces = dissect_record(record)
        raw = record.raw or ""
        clipped_raw, was_clipped = _clip(raw)
        style = (
            '<style>'
            '.elpa-dissect{border:1px solid #263041;border-radius:8px;padding:14px;'
            'background:#0E1117;color:#FAFAFA;font-family:ui-sans-serif,system-ui,sans-serif;line-height:1.5;}'
            '.elpa-dissect h3{margin:0 0 10px 0;font-size:16px;color:#FAFAFA;}'
            '.elpa-dissect-raw{background:#111827;border:1px solid #263041;border-radius:6px;padding:10px;'
            'white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;}'
            '.elpa-dissect-badge{display:inline-block;min-width:1.4em;padding:0 4px;margin:0 2px;'
            'border-radius:999px;background:#16324a;color:#38BDF8;font-weight:700;font-size:12px;text-align:center;'
            'border:1px solid #245b86;vertical-align:baseline;}'
            '.elpa-dissect-list{list-style:none;padding:0;margin:12px 0 0 0;display:flex;flex-direction:column;gap:8px;}'
            '.elpa-dissect-item{background:#111827;border:1px solid #263041;border-radius:6px;padding:8px 10px;'
            'overflow-wrap:anywhere;word-break:break-word;}'
            '.elpa-dissect-label{color:#9CA3AF;font-size:12px;margin-left:6px;}'
            '.elpa-dissect-text{margin-top:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;'
            'white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;}'
            '.elpa-dissect-explain{margin-top:4px;color:#D1D5DB;font-size:13px;}'
            '.elpa-dissect-empty{color:#9CA3AF;margin-top:8px;}'
            '.elpa-dissect-note{color:#9CA3AF;font-size:12px;margin-top:6px;}'
            '</style>'
        )
        parts: list[str] = [style, '<div class="elpa-dissect">', '<h3>로그/패킷 한 줄 해부실</h3>']

        if pieces:
            # decide raw display
            raw_html = None
            # For text logs (raw is meaningful text, not just a number) try badge insertion
            raw_is_meaningful = bool(clipped_raw) and not (clipped_raw.strip().isdigit())
            if raw_is_meaningful:
                raw_html = _render_raw_with_badges(clipped_raw, pieces)
            if raw_html is not None:
                parts.append('<div class="elpa-dissect-raw">')
                parts.append(raw_html)
                if was_clipped:
                    parts.append(_esc(" …(생략)"))
                parts.append('</div>')
            else:
                # show original raw (or note) then pieces as chips/blocks
                if raw_is_meaningful:
                    parts.append('<div class="elpa-dissect-raw">')
                    parts.append(_esc(clipped_raw))
                    if was_clipped:
                        parts.append(_esc(" …(생략)"))
                    parts.append('</div>')
                elif clipped_raw:
                    # e.g. packet raw is line number - show as small note
                    parts.append('<div class="elpa-dissect-note">원문 줄 번호: ' + _esc(clipped_raw) + '</div>')
                # show numbered pieces inline-style as a compact raw-like line when no direct mapping
                parts.append('<div class="elpa-dissect-raw">')
                for i, p in enumerate(pieces):
                    if i:
                        parts.append(" ")
                    parts.append(f'<span class="elpa-dissect-badge">{_esc(_num(p.number))}</span>')
                    parts.append(_esc(p.text))
                parts.append('</div>')

            parts.append('<ol class="elpa-dissect-list">')
            for p in pieces:
                text, clipped = _clip(p.text, 500)
                parts.append('<li class="elpa-dissect-item">')
                parts.append(f'<span class="elpa-dissect-badge">{_esc(_num(p.number))}</span>')
                parts.append(f'<span class="elpa-dissect-label">{_esc(p.label)}</span>')
                parts.append(f'<div class="elpa-dissect-text">{_esc(text)}')
                if clipped:
                    parts.append(_esc(" …(생략)"))
                parts.append('</div>')
                parts.append(f'<div class="elpa-dissect-explain">{_esc(p.explanation)}</div>')
                parts.append('</li>')
            parts.append('</ol>')
        else:
            # no pieces
            if clipped_raw:
                parts.append('<div class="elpa-dissect-raw">')
                parts.append(_esc(clipped_raw))
                if was_clipped:
                    parts.append(_esc(" …(생략)"))
                parts.append('</div>')
            parts.append('<div class="elpa-dissect-empty">이 줄은 나눠서 보여 줄 내용이 없어요.</div>')

        parts.append('</div>')
        return "".join(parts)
    except Exception:
        safe = ""
        try:
            safe = _esc((record.raw or "")[:_MAX_RAW])
        except Exception:
            safe = ""
        return (
            '<div class="elpa-dissect">'
            '<h3>로그/패킷 한 줄 해부실</h3>'
            '<div class="elpa-dissect-empty">이 줄은 나눠서 보여 줄 내용이 없어요.</div>'
            + (f'<div class="elpa-dissect-raw">{safe}</div>' if safe else '')
            + '</div>'
        )
