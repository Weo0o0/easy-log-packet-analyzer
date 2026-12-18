# Lucian UX/UI Prompt #425 · MIT License (c) 2026 Seokwoooo · https://lucianlabs.dev/uxui-prompt/#425
from __future__ import annotations

from dataclasses import replace
from html import escape
import hashlib
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pandas as pd
import streamlit as st
import yaml
import streamlit.components.v1 as components

from elpa import build_conversations, read_evtx, read_pcap, read_text_log
from elpa.export import (
    CONVERSATION_COLUMNS,
    LOG_COLUMNS,
    PACKET_COLUMNS,
    ColumnChoice,
    table_rows,
    to_csv,
    to_export_command,
)
from elpa.filters import (
    FilterCond,
    apply_filters,
    load_filters,
    to_awk,
    to_tshark,
    to_wireshark,
)
from elpa.models import ParseResult, Record
from elpa.hints import compute_hints, load_hints
from elpa.rules import evaluate_rules, load_rules
from elpa.timeline import (
    TimeSettings,
    build_timeline,
    numbers_near,
    record_time,
)
from elpa.layer_help import (
    build_layer_help,
    load_layers,
    load_scenarios,
    render_layer_help,
)
from elpa.dissector import render_dissector_html
from elpa.learning import load_learning
from elpa.lecture import (
    build_incident_lecture,
    render_lecture_empty_html,
    render_lecture_step_html,
)
from elpa.notes import StudyNote, render_note
from elpa.tooltip import annotate_terms, load_glossary, render_term, tooltip_css

HELP_PATH = Path(__file__).resolve().with_name("help.yaml")
EXAMPLES_DIR = Path(__file__).resolve().parent / "examples"
DEMO_SCENARIO_ID = "ssh_dns"
DEMO_LOG_PATH = EXAMPLES_DIR / "ssh_repeated_fail" / "auth.log"
DEMO_PACKET_PATH = EXAMPLES_DIR / "dns_query_answer" / "dns_query_answer.pcap"
SEOUL = ZoneInfo("Asia/Seoul")
_SSHD_PREFIX = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
_YEAR_PATTERNS = (
    re.compile(r"\b((?:19|20)\d{2})[-/](?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\d|3[01])\b"),
    re.compile(r"\b(?:0?[1-9]|[12]\d|3[01])/[A-Z][a-z]{2}/((?:19|20)\d{2})\b"),
    re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+((?:19|20)\d{2})\b"),
)


def _infer_sshd_year(upload=None, file_path: Path | None = None) -> int:
    sample = ""
    if upload is not None and Path(upload.name).suffix.lower() != ".evtx":
        sample = upload.getvalue()[:65536].decode("utf-8", errors="ignore")
    elif file_path is not None and file_path.is_file():
        try:
            with file_path.open("rb") as handle:
                sample = handle.read(65536).decode("utf-8", errors="ignore")
        except OSError:
            sample = ""
    for pattern in _YEAR_PATTERNS:
        match = pattern.search(sample)
        if match:
            year = int(match.group(1))
            if 1970 <= year <= 2100:
                return year
    if file_path is not None and file_path.is_file():
        try:
            year = datetime.fromtimestamp(file_path.stat().st_mtime, SEOUL).year
            if 1970 <= year <= 2100:
                return year
        except OSError:
            pass
    return datetime.now(SEOUL).year


def _render_demo_banner(demo_active: bool) -> None:
    badge = "예시 체험 중 · SSH 로그인 실패 반복 + DNS 질문과 대답" if demo_active else "예시 시나리오 1클릭 체험"
    heading = (
        "대표 예시를 불러와 분석 중이에요"
        if demo_active
        else "파일이 없어도 버튼 한 번으로 바로 체험해 보세요"
    )
    desc = (
        "아래 분석 탭에서 SSH 실패 경고와 DNS 패킷 대화를 바로 살펴볼 수 있어요. 왼쪽에서 직접 파일을 올리면 내 파일이 우선 분석돼요."
        if demo_active
        else "SSH 로그인 실패 반복(auth.log)과 DNS 질문과 대답(.pcap) 번들 예시를 한 번에 불러와 분석 결과를 보여 드려요."
    )
    st.markdown(
        "<style>"
        ".u425{--ux-surface:#262730;--ux-ink:#FAFAFA;--ux-accent:#38BDF8;"
        "position:relative;width:100%;max-width:100%;margin:.25rem 0 .6rem}"
        "@media (prefers-color-scheme:light){:root:not([data-theme='dark']) .u425{--ux-surface:#FFFFFF;--ux-ink:#16151B;--ux-accent:#6A57F2}}"
        ".ux,.ux *,.ux *::before,.ux *::after{box-sizing:border-box}"
        ".ux{font-family:'Pretendard Variable',Pretendard,-apple-system,BlinkMacSystemFont,'Apple SD Gothic Neo','Segoe UI',sans-serif;"
        "color:var(--ux-ink);letter-spacing:-.01em;word-break:keep-all;overflow-wrap:break-word}"
        ".u425-cd{position:relative;isolation:isolate;display:flex;flex-direction:column;align-items:flex-start;justify-content:center;gap:6px;"
        "width:100%;max-width:100%;padding:16px 20px;border-radius:24px;"
        "background:linear-gradient(135deg,#5B47E0 0%,#3D6FF0 55%,#1C9F8C 100%);"
        "box-shadow:0 0 0 1px rgba(255,255,255,.08) inset,0 24px 50px -24px rgba(50,40,160,.7);overflow:hidden;text-align:left;color:#fff}"
        ".u425-cd i.b{position:absolute;z-index:-2;border-radius:50%;filter:blur(28px);animation:u425-drift 12s ease-in-out infinite alternate}"
        ".u425-cd i.b1{width:180px;height:180px;left:-50px;top:-70px;background:rgba(190,170,255,.65)}"
        ".u425-cd i.b2{width:160px;height:160px;right:-50px;bottom:-80px;background:rgba(80,230,200,.5);animation-duration:15s;animation-delay:-6s}"
        "@keyframes u425-drift{0%{transform:translate(0,0) scale(1)}50%{transform:translate(30px,18px) scale(1.1)}100%{transform:translate(-14px,26px) scale(.94)}}"
        ".u425-gl{position:absolute;inset:0;z-index:-1;background:radial-gradient(150px circle at var(--mx,50%) var(--my,40%),rgba(255,255,255,.32),transparent 70%);opacity:0;transition:opacity .4s}"
        ".u425-cd:hover .u425-gl{opacity:1}"
        ".u425-cd::after{content:'';position:absolute;inset:0;z-index:-1;border-radius:inherit;background:linear-gradient(180deg,rgba(255,255,255,.12),transparent 40%);pointer-events:none}"
        ".u425-tag{display:inline-block;padding:2px 10px;border-radius:99px;background:rgba(255,255,255,.18);font-size:12px;font-weight:700}"
        ".u425-cd h2{margin:0;font-size:19px;line-height:1.3;font-weight:850;letter-spacing:-.035em;text-shadow:0 1px 12px rgba(20,10,80,.25);color:#fff}"
        ".u425-cd p{margin:0;font-size:13.5px;line-height:1.45;color:rgba(255,255,255,.92)}"
        "@media (prefers-reduced-motion:reduce){.u425-cd i.b{animation:none!important}.u425-gl{transition-duration:.001ms!important}}"
        "</style>"
        f'<div class="ux u425"><section class="u425-cd">'
        '<i class="b b1" aria-hidden="true"></i><i class="b b2" aria-hidden="true"></i><span class="u425-gl" aria-hidden="true"></span>'
        f'<span class="u425-tag">{escape(badge)}</span>'
        f"<h2>{escape(heading)}</h2>"
        f"<p>{escape(desc)}</p>"
        "</section></div>",
        unsafe_allow_html=True,
    )
    if demo_active:
        start_col, close_col, _ = st.columns([3, 1, 4])
    else:
        start_col, _ = st.columns([3, 5])
        close_col = None
    if start_col.button(
        "대표 예시 1클릭 체험 (SSH 실패 로그 + DNS 패킷)",
        key="demo_start_button",
        type="primary",
    ):
        st.session_state["demo_scenario"] = DEMO_SCENARIO_ID
        st.session_state["main_tabs"] = "분석"
        _clear_upload_links()
        st.rerun()
    if close_col is not None and close_col.button("예시 닫기", key="demo_close_button"):
        st.session_state["demo_scenario"] = None
        _clear_upload_links()
        st.rerun()


def load_help() -> dict:
    if not HELP_PATH.exists():
        return {}
    with HELP_PATH.open(encoding="utf-8") as file:
        return yaml.safe_load(file) or {}


def help_text(help_data: dict, group: str, key: str) -> str:
    return help_data.get(group, {}).get(key) or f"{key}: 설명 없음"


def read_upload(upload, reader) -> ParseResult:
    path = None
    try:
        with tempfile.NamedTemporaryFile(
            delete=False, suffix=Path(upload.name).suffix
        ) as temporary:
            path = temporary.name
            temporary.write(upload.getvalue())
        return reader(path)
    finally:
        if path is not None:
            Path(path).unlink(missing_ok=True)


def _format_when(when: datetime | None, *, subsecond: bool = False) -> str:
    if when is None:
        return ""
    local = when.astimezone(SEOUL)
    if subsecond:
        return local.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return local.strftime("%Y-%m-%d %H:%M:%S")


def _log_time_display(record: Record, kind_group: str, settings: TimeSettings) -> str:
    when = record_time(record, kind_group, settings)
    if when is not None:
        return _format_when(when)
    if kind_group == "sshd":
        match = _SSHD_PREFIX.match(record.raw)
        return match.group(1) if match else ""
    value = record.fields.get("time")
    return str(value) if value else ""


HELP = load_help()
GLOSSARY = load_glossary(HELP_PATH)

# Lucian UX/UI Prompt #437 · MIT License (c) 2026 Seokwoooo · https://lucianlabs.dev/uxui-prompt/#437
_TOOLTIP_THEME_CSS = """<style>
:root{--ux-accent:#38BDF8;--ux-surface:#0E1117;--ux-surface-2:#262730;--ux-ink:#FAFAFA;--ux-line-2:#2d3a4f;--ux-ease:cubic-bezier(.2,.8,.2,1)}
.elpa-term:focus-visible{outline:2px solid var(--ux-accent);outline-offset:2px;border-radius:2px}
.elpa-term>.elpa-tip{font-weight:400;text-align:left;max-width:min(320px,calc(100vw - 32px));animation:elpa-tip-in .16s var(--ux-ease)}
@keyframes elpa-tip-in{from{opacity:0;transform:translateY(4px) scale(.96)}to{opacity:1;transform:none}}
.elpa-term-bar{display:flex;flex-wrap:wrap;gap:6px 10px;margin-bottom:8px;padding:8px 10px;border-radius:8px;background:var(--ux-surface-2);border:1px solid var(--ux-line-2);font-size:13px;line-height:1.6}
.elpa-term-card{margin:4px 0 10px;padding:10px 12px;border-radius:8px;background:var(--ux-surface);border:1px solid var(--ux-line-2);color:var(--ux-ink);font-size:13px;line-height:1.5}
@media (prefers-reduced-motion:reduce){.elpa-term>.elpa-tip{animation:none!important}}
</style>"""


@st.cache_data(show_spinner=False)
def _load_layer_help_data():
    layers, layer_notices = load_layers()
    scenarios, scenario_notices = load_scenarios()
    return layers, scenarios, (*layer_notices, *scenario_notices)


def _show_layer_help(item, source: str) -> None:
    layers, scenarios, notices = _load_layer_help_data()
    layer_help = build_layer_help(item, source, layers, scenarios)
    layer_help = replace(layer_help, notes=(*layer_help.notes, *notices))
    with st.container(border=True):
        st.markdown(render_layer_help(layer_help, glossary=GLOSSARY), unsafe_allow_html=True)


def _show_row_detail(record: Record, source: str) -> None:
    left, right = st.columns(2)
    with left:
        _show_layer_help(record, source)
    with right:
        st.markdown(render_dissector_html(record), unsafe_allow_html=True)


def _show_parse_notices(result: ParseResult, *, packets: bool = False) -> None:
    for notice in result.notices:
        if notice == "pcap 파일이 아닙니다":
            st.error("pcap 파일이 아닙니다")
            st.write(
                "이 파일은 패킷을 저장한 pcap/pcapng 형식이 아닙니다.\n\n"
                "Wireshark에서 저장할 때 형식을 pcap 또는 pcapng로 고르거나,\n"
                "다른 파일을 올려 주세요."
            )
            st.caption("다른 파일 올리기")
        elif "제한을 초과" in notice:
            st.error("파일이 너무 큽니다 (10MB 제한)")
            st.write(
                "이 도구는 공부용이라 10MB까지만 읽습니다.\n\n"
                "Wireshark로 열어 일부만 저장하거나, 더 작은 공개 샘플을 올려 주세요."
            )
            st.caption("다른 파일 올리기")
        elif "잘려" in notice and packets:
            count = re.search(r"(\d+)개", notice)
            number = count.group(1) if count else str(len(result.records))
            st.warning(f"파일 끝이 잘려 {number}개까지만 읽었습니다")
            st.write(
                f"파일을 끝까지 읽지 못했습니다. 읽은 {number}개 패킷만 보여 줍니다.\n\n"
                "마지막 패킷은 일부가 빠져 있을 수 있습니다.\n\n"
                "다시 받은 파일이면 새로 올려 주세요."
            )
            st.caption("다시 올리기")
            st.caption(f"읽은 {number}개 보기")
        else:
            st.info(notice)


def _show_unparsed(result: ParseResult) -> None:
    if not result.unparsed:
        return
    st.warning(
        f"{result.unparsed}줄을 읽지 못했습니다. 원본 줄 번호와 함께 보여 줍니다."
    )
    if result.unparsed_lines:
        st.text(", ".join(map(str, result.unparsed_lines)))
    if result.unparsed_lines_truncated:
        st.text("원본 줄 번호는 처음 1,000개까지만 표시했습니다.")


def _show_empty_records(key: str) -> None:
    st.error("조건에 맞는 줄이 없습니다")
    st.write(
        "지금 필터에 맞는 로그/패킷이 0건입니다.\n\n"
        "필터를 지우거나, 시간 범위를 넓히거나, 다른 열을 골라 보세요."
    )
    if st.button("필터 지우기", key=key):
        st.session_state["step6_로그"] = []
        st.session_state["step6_패킷"] = []
        st.rerun()


def _show_file_error(error: ValueError) -> None:
    message = str(error)
    if "제한을 초과" in message:
        st.error("파일이 너무 큽니다 (10MB 제한)")
        st.write(
            "이 도구는 공부용이라 10MB까지만 읽습니다.\n\n"
            "Wireshark로 열어 일부만 저장하거나, 더 작은 공개 샘플을 올려 주세요."
        )
        st.caption("다른 파일 올리기")
    else:
        st.error(message)


def _columns(help_data: dict, names: list[str]) -> dict:
    return {
        name: (
            st.column_config.NumberColumn(name, help=help_text(help_data, "열", name))
            if name in {"번호", "지속 시간", "패킷 수", "바이트 합계"}
            else st.column_config.TextColumn(name, help=help_text(help_data, "열", name))
        )
        for name in names
    }


def _style_highlights(frame: pd.DataFrame):
    return frame.style.apply(
        lambda row: [
            "background-color: #dbeafe; color: #102a43"
            if "강조" in str(row["표시"])
            else ""
        ]
        * len(row),
        axis=1,
    )


def _render_selectable_table(rows: list[dict], help_data: dict, *, key: str):
    if not rows:
        _show_empty_records(f"{key}_empty")
        return None
    frame = pd.DataFrame(rows)
    has_highlight = "표시" in frame.columns and frame["표시"].astype(str).str.contains(
        "강조"
    ).any()
    version = st.session_state.get(f"{key}_version", 0)
    return st.dataframe(
        _style_highlights(frame) if has_highlight else frame,
        width="stretch",
        height=320,
        hide_index=True,
        column_config=_columns(help_data, list(rows[0])),
        on_select="rerun",
        selection_mode="single-row",
        key=key if version == 0 else f"{key}_{version}",
    )


def _select_columns(tab, columns, records, *, kind_group=None, highlighted=None):
    key = f"columns_{tab}"
    st.session_state.setdefault(key, list(columns))
    selected = st.multiselect(
        "열 고르기", columns, key=key
    )
    _render_help_terms(tab)
    choice = ColumnChoice(tab, tuple(selected))
    rows = table_rows(
        records, choice, time_settings, kind_group=kind_group, highlighted=highlighted
    )
    return choice, rows


def _note_log_add(kind: str, value: str) -> None:
    log = st.session_state.setdefault("note_log", [])
    keys = st.session_state.setdefault("note_log_keys", set(log))
    entry = (kind, value)
    # Keep the oldest 200 entries; later distinct entries are ignored.
    if entry not in keys and len(log) < 200:
        log.append(entry)
        keys.add(entry)


def _render_help_detail(term: str, meaning: object) -> None:
    title = render_term(term, GLOSSARY)
    if isinstance(meaning, dict):
        parts = []
        cat = str(meaning.get("분류") or "").strip()
        desc = str(meaning.get("뜻") or "").strip()
        analogy = str(meaning.get("비유") or "").strip()
        if cat:
            parts.append(f'<span class="elpa-tip-cat">{escape(cat)}</span>')
        parts.append(f'<span class="elpa-tip-term">{title}</span>')
        if desc:
            parts.append(f'<span class="elpa-tip-meaning">{escape(desc)}</span>')
        if analogy:
            parts.append(f'<span class="elpa-tip-analogy">비유: {escape(analogy)}</span>')
        body = "".join(parts)
    else:
        body = (
            f'<span class="elpa-tip-term">{title}</span>'
            f'<span class="elpa-tip-meaning">{escape(str(meaning))}</span>'
        )
    st.markdown(f'<div class="elpa-term-card">{body}</div>', unsafe_allow_html=True)


def _render_help_terms(scope: str) -> None:
    with st.expander("용어 도움말 (?)", expanded=False):
        if GLOSSARY:
            chips = " · ".join(render_term(term, GLOSSARY) for term in GLOSSARY)
            st.markdown(f'<div class="elpa-term-bar">{chips}</div>', unsafe_allow_html=True)
        for group, terms in HELP.items():
            if not isinstance(terms, dict):
                continue
            st.caption(group)
            for term, meaning in terms.items():
                key = f"{group}.{term}"
                if st.button(f"? {term}", key=f"help_term_{scope}_{key}"):
                    _note_log_add("term", key)
                    st.session_state["open_help_term"] = key
                if st.session_state.get("open_help_term") == key:
                    _render_help_detail(term, meaning)


def _filtered_records(records: list[Record], kind: str) -> list[Record]:
    fields = {
        "로그": ["srcip", "status", "time"],
        "패킷": ["src", "dst", "port", "protocol", "time"],
    }[kind]
    key = f"step6_{kind}"
    conds = st.session_state.setdefault(key, [])
    options = {
        field: sorted(
            {
                str(record.fields[field])
                for record in records
                if record.fields.get(field) is not None
            }
            | (
                {
                    str(value)
                    for record in records
                    for value in (record.fields.get("sport"), record.fields.get("dport"))
                    if value is not None
                }
                if field == "port"
                else set()
            )
        )
        for field in fields
    }
    st.subheader("필터")
    if fields and any(options.values()):
        field = st.selectbox(
            "필터 열", [name for name in fields if options[name]], key=f"{key}_field"
        )
        value = st.selectbox("필터 값", options[field], key=f"{key}_value")
        if st.button("필터 추가", key=f"{key}_add"):
            condition = FilterCond(field, "==", value)
            if condition not in conds:
                conds.append(condition)
                st.session_state[key] = conds
                st.rerun()
    for index, cond in enumerate(conds):
        button_col, chip_col = st.columns([1, 5])
        chip_col.text(f"{cond.field} == {cond.value}")
        if button_col.button("지우기", key=f"{key}_remove_{index}"):
            conds.pop(index)
            st.session_state[key] = conds
            st.rerun()
    filtered = apply_filters(records, conds)
    table = load_filters()
    ws_filter = to_wireshark(conds, table)
    if ws_filter:
        _note_log_add("filter", ws_filter)
    if not filtered and conds:
        _show_empty_records(f"{key}_empty")
    return filtered


def _render_filter_commands(
    conds: list[FilterCond], filename: str, awk_ok: bool = False
) -> None:
    st.subheader("명령 번역")
    table = load_filters()
    for label, command in (
        ("Wireshark", to_wireshark(conds, table)),
        ("tshark", to_tshark(conds, table, filename)),
        ("awk", to_awk(conds, table, filename) if awk_ok else None),
    ):
        st.caption(label)
        st.code(command or "번역 없음")


def _move_lecture_step(state_key: str, delta: int, last_index: int) -> None:
    raw = st.session_state.get(state_key, 0)
    current = raw if isinstance(raw, int) and not isinstance(raw, bool) else 0
    st.session_state[state_key] = max(0, min(last_index, current + delta))


def _render_alert_lecture(
    alert,
    records,
    *,
    rule,
    packet_records,
    log_kind: str,
    settings: TimeSettings,
    scope: str,
    index: int,
) -> None:
    st.divider()
    st.markdown("**사건 흐름 강의 (참조 추적)**")
    steps = build_incident_lecture(
        alert,
        records,
        rule=rule,
        packet_records=packet_records,
        log_kind=log_kind,
        settings=settings,
    )
    if not steps:
        st.markdown(render_lecture_empty_html(), unsafe_allow_html=True)
        return
    state_key = f"lecture_step_{scope}_{index}"
    last_index = len(steps) - 1
    raw = st.session_state.get(state_key, 0)
    step_index = max(
        0,
        min(last_index, raw if isinstance(raw, int) and not isinstance(raw, bool) else 0),
    )
    st.session_state[state_key] = step_index
    step = steps[step_index]
    st.markdown(render_lecture_step_html(step, total=len(steps)), unsafe_allow_html=True)
    prev_col, step_col, next_col = st.columns([1, 1, 1])
    prev_col.button(
        "◀ 이전",
        key=f"{scope}_alert_lecture_prev_{index}",
        disabled=step_index == 0,
        on_click=_move_lecture_step,
        args=(state_key, -1, last_index),
    )
    step_col.caption(f"STEP {step.index}/{len(steps)}")
    next_col.button(
        "다음 ▶",
        key=f"{scope}_alert_lecture_next_{index}",
        disabled=step_index >= last_index,
        on_click=_move_lecture_step,
        args=(state_key, 1, last_index),
    )


def _render_alerts(
    records,
    target: str,
    settings: TimeSettings,
    *,
    scope: str,
    unparsed: int = 0,
    hint_items=None,
    hint_target: str | None = None,
    packet_records=None,
) -> set[int]:
    rules, rule_notices = load_rules()
    hints, hint_notices = load_hints()
    alerts = evaluate_rules(records, rules, target, settings, unparsed)
    selected: set[int] = set()
    enough = sum(alert.confidence == "근거 충분" for alert in alerts)
    levels = {level: sum(alert.level == level for alert in alerts) for level in ("높음", "중간", "낮음")}
    st.caption(
        f"경고 {len(alerts)}건 · 높음 {levels['높음']} · 중간 {levels['중간']} · 낮음 {levels['낮음']} · "
        f"근거 충분 {enough} · 더 확인 필요 {len(alerts) - enough}"
    )
    if not alerts:
        st.text("규칙에 걸린 경고가 없습니다. 이것은 안전하다는 뜻이 아닙니다.")
    rule_by_id = {rule.id: rule for rule in rules}
    shown = st.session_state.setdefault("note_alerts", [])
    shown_keys = st.session_state.setdefault(
        "note_alert_keys",
        {(item.rule_id, item.msg, tuple(item.evidence)) for item in shown},
    )
    for index, alert in enumerate(alerts):
        alert_key = (alert.rule_id, alert.msg, tuple(alert.evidence))
        if alert_key not in shown_keys and len(shown) < 200:
            shown.append(alert)
            shown_keys.add(alert_key)
        rule = rule_by_id[alert.rule_id]
        trust = f"[{alert.confidence}]"
        with st.expander(f"[{alert.level}] {trust} {alert.msg}", expanded=False):
            color = "#22c55e" if alert.confidence == "근거 충분" else "#f59e0b"
            st.markdown(
                f'<div style="border:1px solid {color};padding:.5rem;border-radius:.5rem">'
                f'<b>{escape(trust)}</b></div>', unsafe_allow_html=True
            )
            st.text(f"[!] [분류: {alert.category}] [level: {alert.level}]")
            st.text(f"[신뢰도: {alert.confidence}]")
            st.text(f"제목: {alert.msg}")
            st.markdown(
                f"<div>왜 이상한가: {annotate_terms(rule.why, GLOSSARY)}</div>",
                unsafe_allow_html=True,
            )
            st.text("근거: " + ", ".join(map(str, alert.evidence)) + "  [원본 보기]")
            if alert.confidence == "더 확인 필요":
                st.text(f"더 확인 필요: {alert.confidence_reason}")
            else:
                st.text(f"신뢰도 판단: {alert.confidence_reason}")
            st.markdown(
                f"<div>다음 확인 단계: {annotate_terms(rule.next_steps, GLOSSARY)}</div>",
                unsafe_allow_html=True,
            )
            st.text("Wireshark에서는: " + rule.wireshark_filter.replace("{track}", alert.track_value))
            st.text("오해 주의:")
            st.markdown(
                f"<div>{annotate_terms(rule.caution, GLOSSARY)}</div>",
                unsafe_allow_html=True,
            )
            choice = st.selectbox(
                "[원본 보기] 근거 줄/패킷 강조", [None, *alert.evidence],
                format_func=lambda value: "선택 안 함" if value is None else str(value),
                key=f"{scope}_alert_evidence_{index}",
            )
            if choice is not None:
                selected.add(choice)
            if rule.suricata_example:
                with st.expander("Suricata 룰 예시 (참고용, 실행 안 함)", expanded=False):
                    st.caption("Suricata 룰 예시 (참고용, 실행 안 함)")
                    st.code(rule.suricata_example)
            _render_alert_lecture(
                alert,
                records,
                rule=rule,
                packet_records=None if target == "pcap" else packet_records,
                log_kind=target,
                settings=settings,
                scope=scope,
                index=index,
            )
    matched_hints = compute_hints(
        hint_items if hint_items is not None else records, hints, hint_target or target
    )
    with st.expander("오해 힌트", expanded=False):
        for hint in matched_hints:
            st.text(f"{hint.text} (근거: {', '.join(map(str, hint.evidence))})")
        if not matched_hints:
            st.text("해당하는 오해 힌트가 없습니다.")
    for notice in (*rule_notices, *hint_notices):
        st.warning(escape(notice))
    return selected


def _summary_time(
    log_records: list[Record],
    packet_records: list[Record],
    log_kind: str,
    settings: TimeSettings,
) -> str:
    values = []
    for record in packet_records:
        when = record_time(record, "pcap", settings)
        text = _format_when(when, subsecond=True)
        if text:
            values.append(text)
    for record in log_records:
        text = _log_time_display(record, log_kind, settings)
        if text and re.match(r"\d{4}-\d\d-\d\d ", text):
            values.append(text)
    if not values:
        return "시간 범위를 확인할 수 없습니다."
    return f"시간 범위 {min(values)} ~ {max(values)} (Asia/Seoul)"


_card_swiper = components.declare_component(
    "card_swiper", path=str(Path(__file__).resolve().parent / "elpa/components/card_swiper")
)


def card_swiper(cards: list[str], index: int, key: str) -> int | None:
    return _card_swiper(cards=cards, index=index, key=key, default=None)


def _move_learning_index(delta: int, last_index: int) -> None:
    index = max(0, min(last_index, st.session_state["learning_index"] + delta))
    st.session_state["learning_index"] = index
    st.session_state["learning_cards"] = index
    st.session_state["learning_swiper_value"] = index


def _learning_view() -> None:
    scenarios, notices = load_learning()
    for notice in notices:
        st.warning(escape(notice))
    if not scenarios:
        st.info("시나리오 없음")
        return
    opened = st.session_state.get("learning_open")
    if opened:
        scenario = next((item for item in scenarios if item.id == opened), None)
        if scenario is None:
            st.session_state["learning_open"] = None
            st.session_state["learning_stage"] = 0
        else:
            stage_index = max(0, min(2, int(st.session_state.get("learning_stage", 0))))
            st.session_state["learning_stage"] = stage_index
            stage = scenario.stages[stage_index]
            st.subheader(escape(scenario.title))
            if scenario.example_only:
                st.caption("교육용 예시")
            with st.container(border=True):
                st.markdown(f"**[{escape(stage.title)}]** {escape(stage.text)}")
                for line in stage.lines:
                    st.markdown(f"`{escape(line)}`")
            st.caption(f"단계 {'●' * (stage_index + 1)}{'○' * (2 - stage_index)} · 단계 {stage_index + 1} / 3")
            previous, following, home = st.columns(3)
            if previous.button("이전", disabled=stage_index == 0, key="learning_stage_previous"):
                st.session_state["learning_stage"] = stage_index - 1
                st.rerun()
            if following.button("다음", disabled=stage_index == 2, key="learning_stage_next"):
                st.session_state["learning_stage"] = stage_index + 1
                st.rerun()
            if home.button("처음으로", key="learning_home"):
                st.session_state["learning_open"] = None
                st.session_state["learning_stage"] = 0
                st.rerun()
            return
    index = max(0, min(len(scenarios) - 1, int(st.session_state.get("learning_index", 0))))
    st.session_state["learning_index"] = index
    updated = card_swiper([item.title for item in scenarios], index, "learning_cards")
    if (
        isinstance(updated, int)
        and not isinstance(updated, bool)
        and updated != st.session_state.get("learning_swiper_value")
    ):
        st.session_state["learning_swiper_value"] = updated
        st.session_state["learning_index"] = max(0, min(len(scenarios) - 1, updated))
        index = st.session_state["learning_index"]
        st.rerun()
    scenario = scenarios[index]
    with st.container(border=True):
        st.markdown(f"### {escape(scenario.title)}")
        st.markdown(f"근거 샘플: {escape(scenario.sample)}")
        if scenario.example_only:
            st.markdown("`교육용 예시` 배지")
        if st.button("열기", key="learning_open_button"):
            st.session_state["learning_open"] = scenario.id
            st.session_state["learning_stage"] = 0
            st.rerun()
    previous, count, following = st.columns([1, 2, 1])
    previous.button(
        "이전",
        key="learning_previous",
        disabled=index == 0,
        on_click=_move_learning_index,
        args=(-1, len(scenarios) - 1),
    )
    count.markdown(f"<p style='text-align:center'>{escape(str(index + 1))} / {escape(str(len(scenarios)))}</p>", unsafe_allow_html=True)
    following.button(
        "다음",
        key="learning_next",
        disabled=index == len(scenarios) - 1,
        on_click=_move_learning_index,
        args=(1, len(scenarios) - 1),
    )


def _subtab(name: str, labels: list[str]):
    tabs = st.tabs(labels, key=f"sub_{name}", on_change="rerun")
    selected = next((index for index, tab in enumerate(tabs) if tab.open), 0)
    return tabs, selected


def _clear_upload_links():
    for key in ("time_center", "time_link_from", "prev_log_rows", "prev_packet_rows", "step7_conversation_highlights", "step7_log_highlights", "step7_packet_highlights", "note_alerts", "note_alert_keys"):
        st.session_state.pop(key, None)
    for key in [k for k in st.session_state if k.startswith("lecture_step_")]:
        st.session_state.pop(key, None)
    if "note_log" in st.session_state:
        st.session_state["note_log"] = [entry for entry in st.session_state["note_log"] if entry[0] != "filter"]
        st.session_state["note_log_keys"] = set(st.session_state["note_log"])
    for key in ("log_table_version", "packet_table_version", "conversation_table_version"):
        st.session_state[key] = st.session_state.get(key, 0) + 1


def _file_id(upload):
    if not upload:
        return None
    file_id = getattr(upload, "file_id", None)
    if file_id is not None:
        return file_id
    content = upload.getvalue()
    return f"{upload.name}:{len(content)}:{hashlib.sha256(content).hexdigest()}"


def _render_export_view(tab: str, columns: tuple[str, ...], records, filename: str,
                        tool: str | None, *, kind_group: str | None = None,
                        highlighted: set[int] | None = None, conds=None, awk_ok=False):
    choice = ColumnChoice(tab, tuple(st.session_state.get(f"columns_{tab}", list(columns))))
    rows = table_rows(records, choice, time_settings, kind_group=kind_group, highlighted=highlighted)
    st.download_button("CSV", to_csv(rows, choice), file_name=f"{Path(filename).stem}.csv", mime="text/csv", key=f"{tab}_csv")
    filters = load_filters()
    command = to_export_command(tool, choice, filters, filename) if tool else None
    if command:
        st.code(command)
    with st.expander("명령 번역", expanded=False):
        _render_filter_commands(conds or [], filename, awk_ok)
    return rows


def _render_note_download(file_names: list[str]) -> None:
    note_log = st.session_state.setdefault("note_log", [])
    note = StudyNote(
        file_names=file_names,
        alerts=st.session_state.get("note_alerts", []),
        filters=[value for kind, value in note_log if kind == "filter"],
        terms=[value for kind, value in note_log if kind == "term"],
        created_at=datetime.now(timezone.utc),
    )
    st.download_button(
        "공부 노트 내보내기",
        render_note(note),
        file_name="study-note.md",
        mime="text/markdown",
        disabled=not file_names,
        key="study_note_download",
    )


st.set_page_config(page_title="easy-log-packet-analyzer", layout="wide")
st.markdown(tooltip_css() + _TOOLTIP_THEME_CSS, unsafe_allow_html=True)
st.title("easy-log-packet-analyzer")
st.markdown(
    f"<div>{annotate_terms('로그와 패킷을 한곳에서, 쉬운 한국어로', GLOSSARY)}</div>",
    unsafe_allow_html=True,
)
st.caption("지원: auth.log(sshd) · access.log · .evtx · .pcap/.pcapng · 최대 10MB")

with st.sidebar:
    st.subheader("파일 올리기")
    st.warning("업로드 파일은 분석 직후 임시 삭제돼요 · 회사 실무 로그나 개인정보가 담긴 파일은 올리지 마세요")
    log_upload = st.file_uploader("로그 파일 올리기", key="log_upload")
    log_type = "sshd"
    if log_upload and Path(log_upload.name).suffix.lower() != ".evtx":
        log_type = st.selectbox("로그 형식", ["sshd", "access"], format_func=lambda value: "auth.log (sshd)" if value == "sshd" else "access.log", key="log_type")
    packet_upload = st.file_uploader("패킷 파일 올리기", key="packet_upload")
    if (log_upload or packet_upload) and st.session_state.get("demo_scenario"):
        st.session_state["demo_scenario"] = None
        _clear_upload_links()
    demo_active = bool(st.session_state.get("demo_scenario")) and not log_upload and not packet_upload
    year_source = (
        ("upload", _file_id(log_upload))
        if log_upload
        else (("demo", st.session_state.get("demo_scenario")) if demo_active else None)
    )
    if "sshd_year" not in st.session_state or st.session_state.get("sshd_year_source") != year_source:
        st.session_state["sshd_year"] = _infer_sshd_year(
            log_upload, DEMO_LOG_PATH if demo_active else None
        )
        st.session_state["sshd_year_source"] = year_source
    st.subheader("시간 연결")
    log_tz = st.text_input(
        "로그에 적힌 시간대",
        value="Asia/Seoul",
        key="log_tz",
        help="로그 파일에 적힌 시각의 기준 시간대예요. 예: Asia/Seoul, UTC",
    )
    sshd_year = st.number_input(
        "auth.log 연도",
        min_value=1970,
        max_value=2100,
        step=1,
        key="sshd_year",
        help="sshd(auth.log) 로그에는 연도가 빠져 있어 시간 연결과 경고 계산에 필요해요. 로그·파일 정보나 올해로 자동 설정되며 직접 바꿀 수 있어요.",
    )
    st.caption("연도는 자동 기본값이며 직접 바꿀 수 있어요")
    window_seconds = int(
        st.number_input(
            "같은 사건으로 묶을 시간 범위(초)",
            min_value=0,
            max_value=86400,
            value=5,
            step=1,
            key="window_seconds",
            help="로그 한 줄이나 패킷 하나를 고르면 앞뒤로 이 초 안에 있는 다른 기록을 함께 강조해요.",
        )
    )

_render_demo_banner(demo_active)

for key, upload in (("log_file_id", log_upload), ("packet_file_id", packet_upload)):
    identity = _file_id(upload)
    if key in st.session_state and st.session_state[key] != identity:
        _clear_upload_links()
    st.session_state[key] = identity

time_settings = TimeSettings(log_tz=log_tz or "Asia/Seoul", sshd_year=int(sshd_year) if sshd_year is not None else None, window_seconds=window_seconds)
log_result = packet_result = None
log_name = log_upload.name if log_upload else None
packet_name = packet_upload.name if packet_upload else None
with st.spinner("파일을 읽는 중입니다…"):
    if log_upload:
        try:
            extension = Path(log_upload.name).suffix.lower()
            log_result = read_upload(log_upload, read_evtx if extension == ".evtx" else lambda path: read_text_log(path, log_type))
        except ValueError as error:
            _show_file_error(error)
    if packet_upload:
        try:
            packet_result = read_upload(packet_upload, read_pcap)
        except ValueError as error:
            _show_file_error(error)
    if demo_active:
        missing_examples: list[str] = []
        if DEMO_LOG_PATH.is_file():
            try:
                log_result = read_text_log(str(DEMO_LOG_PATH), "sshd")
                log_name = DEMO_LOG_PATH.name
            except (ValueError, OSError) as error:
                _show_file_error(error) if isinstance(error, ValueError) else st.warning("예시 로그 파일을 읽지 못했습니다.")
        else:
            missing_examples.append(DEMO_LOG_PATH.name)
        if DEMO_PACKET_PATH.is_file():
            try:
                packet_result = read_pcap(str(DEMO_PACKET_PATH))
                packet_name = DEMO_PACKET_PATH.name
            except (ValueError, OSError) as error:
                _show_file_error(error) if isinstance(error, ValueError) else st.warning("예시 패킷 파일을 읽지 못했습니다.")
        else:
            missing_examples.append(DEMO_PACKET_PATH.name)
        if missing_examples:
            st.warning(
                f"예시 파일을 찾지 못했습니다({', '.join(missing_examples)}). 저장소의 examples 폴더를 확인해 주세요."
            )

log_records = log_result.records if log_result else []
packet_records = packet_result.records if packet_result else []
conversations = build_conversations(packet_records)
log_kind = "evtx" if log_upload and Path(log_upload.name).suffix.lower() == ".evtx" else log_type
log_points = build_timeline(log_records, log_kind, time_settings)
packet_points = build_timeline(packet_records, "pcap", time_settings)

learning_tab, analysis_tab = st.tabs(["시나리오 학습", "분석"], key="main_tabs")
with learning_tab:
    _learning_view()

with analysis_tab:
    st.subheader("요약")
    metrics = st.columns(4)
    metrics[0].metric("로그", len(log_records))
    metrics[1].metric("패킷", len(packet_records))
    metrics[2].metric("대화", len(conversations))
    metrics[3].metric("읽지 못한 줄", log_result.unparsed if log_result else 0)
    st.caption("로그·패킷·대화의 전체 건수입니다.")
    _render_note_download(
        [name for name in (log_name, packet_name) if name],
    )
    st.write(_summary_time(log_records, packet_records, log_kind, time_settings))
    if not log_name and not packet_name:
        st.info("아직 파일이 없습니다")
        st.write("로그나 pcap 파일을 올리면 여기에 요약이 나옵니다.")
    log_tab, packet_tab, conversation_tab = st.tabs(["로그 탭", "패킷 탭", "대화 요약 탭"])

    with log_tab:
        subtabs, active = _subtab("log", ["요약", "표", "내보내기·명령어"])
        with subtabs[active]:
            if active == 0:
                if log_result:
                    st.session_state["step7_log_highlights"] = _render_alerts(log_records, log_kind, time_settings, scope="log", unparsed=log_result.unparsed, packet_records=packet_records)
                    _show_parse_notices(log_result)
                    _show_unparsed(log_result)
                    if not log_records and log_result.unparsed:
                        st.error("읽을 수 없는 로그 형식입니다")
                        st.write("지금은 auth.log(sshd), Apache/Nginx access.log,\nWindows .evtx만 읽습니다. 이 파일에서 읽은 줄은 0줄입니다.\n\n지원 목록과 샘플 링크를 확인해 주세요.")
                        st.caption("지원 형식 보기 · 다른 파일 올리기")
                else:
                    st.info("로그 파일을 올리면 여기에 요약이 나옵니다")
            elif active == 1:
                if log_result:
                    visible = _filtered_records(log_records, "로그")
                    time_center, time_from = st.session_state.get("time_center"), st.session_state.get("time_link_from")
                    linked = (numbers_near(log_points, time_center, time_settings.window_seconds) if time_center is not None and time_from == "packet" else set()) | st.session_state.get("step7_log_highlights", set())
                    choice, rows = _select_columns("logs", LOG_COLUMNS, visible, kind_group=log_kind, highlighted=linked)
                    event = _render_selectable_table(rows, HELP, key="log_table") if visible else None
                    selected = event.selection.rows if event is not None else []
                    if len(selected) == 1:
                        _show_row_detail(visible[selected[0]], "log")
                    previous = st.session_state.get("prev_log_rows", [])
                    st.session_state["prev_log_rows"] = list(selected)
                    if selected != previous:
                        if selected:
                            st.session_state["packet_table_version"] = st.session_state.get("packet_table_version", 0) + 1
                            st.session_state["prev_packet_rows"] = []
                            when = record_time(visible[selected[0]], log_kind, time_settings)
                            if when is not None:
                                st.session_state["time_center"], st.session_state["time_link_from"] = when, "log"
                        elif st.session_state.get("time_link_from") == "log":
                            st.session_state.pop("time_center", None)
                            st.session_state.pop("time_link_from", None)
                        st.rerun()
                    packet_linked = numbers_near(packet_points, time_center, time_settings.window_seconds) if time_center is not None and time_from == "log" else set()
                    if packet_name and packet_linked:
                        st.info("패킷 탭에서 강조해 두었습니다")
                    elif packet_name and time_from == "packet" and linked:
                        st.info("패킷 탭에서 고른 시각 앞뒤 몇 초를 강조해 두었습니다")
                else:
                    st.info("로그 파일을 올리면 여기에 표가 나옵니다")
            else:
                if log_result and log_name:
                    _render_export_view("logs", LOG_COLUMNS, log_records, log_name, "awk" if log_kind == "access" else None, kind_group=log_kind, conds=st.session_state.get("step6_로그", []), awk_ok=log_kind == "access")
                else:
                    st.info("로그 파일을 올리면 여기에 내보내기 명령이 나옵니다")

    with packet_tab:
        subtabs, active = _subtab("packet", ["요약", "표", "내보내기·명령어"])
        with subtabs[active]:
            if active == 0:
                if packet_result:
                    st.session_state["step7_packet_highlights"] = _render_alerts(packet_records, "pcap", time_settings, scope="packet", unparsed=packet_result.unparsed)
                    _show_parse_notices(packet_result, packets=True)
                    _show_unparsed(packet_result)
                else:
                    st.info("패킷 파일을 올리면 여기에 요약이 나옵니다")
            elif active == 1:
                if packet_result:
                    time_center, time_from = st.session_state.get("time_center"), st.session_state.get("time_link_from")
                    linked = numbers_near(packet_points, time_center, time_settings.window_seconds) if time_center is not None and time_from == "log" else set()
                    highlighted = linked | st.session_state.get("step7_conversation_highlights", set()) | st.session_state.get("step7_packet_highlights", set())
                    visible = _filtered_records(packet_records, "패킷")
                    choice, rows = _select_columns("packets", PACKET_COLUMNS, visible, kind_group="pcap", highlighted=highlighted)
                    event = _render_selectable_table(rows, HELP, key="packet_table") if visible else None
                    selected = event.selection.rows if event is not None else []
                    if len(selected) == 1:
                        _show_row_detail(visible[selected[0]], "packet")
                    previous = st.session_state.get("prev_packet_rows", [])
                    st.session_state["prev_packet_rows"] = list(selected)
                    if selected != previous:
                        if selected:
                            st.session_state["log_table_version"] = st.session_state.get("log_table_version", 0) + 1
                            st.session_state["prev_log_rows"] = []
                            when = record_time(visible[selected[0]], "pcap", time_settings)
                            if when is not None:
                                st.session_state["time_center"], st.session_state["time_link_from"] = when, "packet"
                        elif st.session_state.get("time_link_from") == "packet":
                            st.session_state.pop("time_center", None)
                            st.session_state.pop("time_link_from", None)
                        st.rerun()
                    log_linked = numbers_near(log_points, time_center, time_settings.window_seconds) if time_center is not None and time_from == "packet" else set()
                    if log_name and log_linked:
                        st.info("로그 탭에서 강조해 두었습니다")
                    elif log_name and time_from == "log" and linked:
                        st.info("로그 탭에서 고른 시각 앞뒤 몇 초를 강조해 두었습니다")
                    if visible:
                        selected_packet = st.selectbox("패킷 상세", range(len(visible)), format_func=lambda i: f"패킷 #{visible[i].line_number}")
                        record = visible[selected_packet]
                        with st.expander(f"#{record.line_number} {record.fields.get('summary') or record.kind}", expanded=False):
                            summary_text = str(record.fields.get("summary") or record.kind)
                            st.markdown(
                                f"<div>패킷 흐름: {annotate_terms(summary_text, GLOSSARY)}</div>",
                                unsafe_allow_html=True,
                            )
                            st.write({key: value for key, value in record.fields.items() if value is not None})
                            st.text(f"Wireshark에서는: frame.number == {record.line_number}")
                            st.text("원본 값: 확인 못 함")
                else:
                    st.info("패킷 파일을 올리면 여기에 표가 나옵니다")
            else:
                if packet_result and packet_name:
                    _render_export_view("packets", PACKET_COLUMNS, packet_records, packet_name, "tshark", kind_group="pcap", conds=st.session_state.get("step6_패킷", []))
                else:
                    st.info("패킷 파일을 올리면 여기에 내보내기 명령이 나옵니다")

    with conversation_tab:
        subtabs, active = _subtab("conversation", ["요약", "표", "내보내기·명령어"])
        with subtabs[active]:
            if active == 0:
                st.markdown(
                    f"<div>{annotate_terms('대화를 먼저 보고, 필요하면 패킷으로 내려갑니다', GLOSSARY)}</div>",
                    unsafe_allow_html=True,
                )
                if packet_result:
                    st.session_state["step7_conversation_highlights"] = _render_alerts(packet_records, "pcap", time_settings, scope="conversation", unparsed=packet_result.unparsed, hint_items=conversations, hint_target="conversation")
                else:
                    st.info("패킷 파일을 올리면 대화 요약이 나옵니다")
            elif active == 1:
                if packet_result:
                    choice, rows = _select_columns("conversations", CONVERSATION_COLUMNS, conversations, kind_group="pcap")
                    if rows:
                        version = st.session_state.get("conversation_table_version", 0)
                        event = st.dataframe(pd.DataFrame(rows), width="stretch", height=320, hide_index=True, column_config=_columns(HELP, list(rows[0])), on_select="rerun", selection_mode="single-row", key="conversation_table" if version == 0 else f"conversation_table_{version}")
                        if len(event.selection.rows) == 1:
                            _show_layer_help(conversations[event.selection.rows[0]], "conversation")
                    else:
                        _show_empty_records("conversation_empty")
                else:
                    st.info("패킷 파일을 올리면 여기에 대화 표가 나옵니다")
            else:
                if packet_result and packet_name:
                    choice = ColumnChoice("conversations", tuple(st.session_state.get("columns_conversations", list(CONVERSATION_COLUMNS))))
                    rows = table_rows(conversations, choice, time_settings, kind_group="pcap")
                    st.download_button("CSV", to_csv(rows, choice), file_name=f"{Path(packet_name).stem}.csv", mime="text/csv", key="conversations_csv")
                else:
                    st.info("패킷 파일을 올리면 대화를 내보낼 수 있습니다")
