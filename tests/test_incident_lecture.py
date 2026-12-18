from pathlib import Path

from streamlit.testing.v1 import AppTest

from elpa.lecture import (
    build_incident_lecture,
    render_lecture_empty_html,
    render_lecture_step_html,
)
from elpa.models import Record
from elpa.rules import Alert, Rule
from elpa.timeline import TimeSettings


ROOT = Path(__file__).resolve().parents[1]


def _log_record(line: int, month: str, day: str, clock: str, msg: str) -> Record:
    raw = f"{month} {day} {clock} host sshd[1]: {msg}"
    return Record(
        line_number=line,
        kind="sshd 실패",
        fields={"month": month, "day": day, "time": clock, "srcip": "192.0.2.10"},
        raw=raw,
    )


def _packet_record(line: int, ts: str, summary: str = "Ethernet / IP / TCP") -> Record:
    return Record(
        line_number=line,
        kind="TCP",
        fields={
            "time": ts,
            "src": "192.0.2.10",
            "dst": "198.51.100.20",
            "sport": "40000",
            "dport": "22",
            "transport": "TCP",
            "protocol": "TCP",
            "flags": "S",
            "length": "60",
            "summary": summary,
        },
        raw=str(line),
    )


def _alert(evidence: tuple[int, ...], **kwargs) -> Alert:
    base = dict(
        rule_id="R-001",
        track_value="192.0.2.10",
        level="중간",
        category="무차별 대입",
        msg="SSH 실패가 반복됐어요",
        evidence=evidence,
        confidence="근거 충분",
        confidence_reason="테스트",
        why="짧은 시간에 실패가 반복됨",
        next_steps="원본 로그 확인",
        wireshark_filter="",
        caution="오탐 가능",
        suricata_example="",
    )
    base.update(kwargs)
    return Alert(**base)


def _rule() -> Rule:
    return Rule(
        id="R-001",
        version=1,
        target="sshd",
        conditions=(),
        count=2,
        seconds=60,
        track="srcip",
        level="중간",
        category="무차별 대입",
        msg="SSH 실패가 반복됐어요",
        why="짧은 시간에 실패가 반복됨",
        next_steps="원본 로그 확인",
        caution="오탐 가능",
    )


def test_build_incident_lecture_sorts_by_time_and_renders_step_counter():
    # evidence is intentionally out of time order
    records = [
        _log_record(20, "Dec", "10", "06:56:01", "Failed password for root from 192.0.2.10 port 22 ssh2"),
        _log_record(10, "Dec", "10", "06:55:01", "Failed password for root from 192.0.2.10 port 22 ssh2"),
        _log_record(30, "Dec", "10", "06:57:01", "Failed password for root from 192.0.2.10 port 22 ssh2"),
    ]
    alert = _alert((20, 10, 30))
    settings = TimeSettings(log_tz="Asia/Seoul", sshd_year=2023)

    steps = build_incident_lecture(alert, records, rule=_rule(), log_kind="sshd", settings=settings)

    assert [s.number for s in steps] == [10, 20, 30]
    assert [s.index for s in steps] == [1, 2, 3]
    assert all(s.total == 3 for s in steps)
    html = render_lecture_step_html(steps[0], total=len(steps))
    assert "STEP 1/3" in html


def test_build_incident_lecture_links_nearby_packets_and_reports_empty():
    records = [
        _log_record(10, "Dec", "10", "06:55:01", "Failed password for root from 192.0.2.10 port 22 ssh2"),
    ]
    # 2023-12-10 06:55:01 +09:00 == 2023-12-09 21:55:01 UTC
    near_ts = "1702158901.0"
    far_ts = "1702159999.0"
    packets = [
        _packet_record(100, near_ts, "TCP SYN"),
        _packet_record(200, far_ts, "TCP FAR"),
    ]
    alert = _alert((10,))
    settings = TimeSettings(log_tz="Asia/Seoul", sshd_year=2023, window_seconds=5)

    steps = build_incident_lecture(
        alert,
        records,
        rule=_rule(),
        packet_records=packets,
        log_kind="sshd",
        settings=settings,
    )

    assert steps[0].related_packets == [100]
    assert any("#100" in item for item in steps[0].chain)
    assert not any("#200" in item for item in steps[0].chain)

    no_packet_steps = build_incident_lecture(
        alert,
        records,
        rule=_rule(),
        packet_records=[],
        log_kind="sshd",
        settings=settings,
    )
    assert no_packet_steps[0].related_packets == []
    assert "연관 패킷 없음" in render_lecture_step_html(no_packet_steps[0])


def test_build_incident_lecture_handles_empty_and_unreadable_evidence():
    alert = _alert((), track_value="192.0.2.10")
    steps = build_incident_lecture(alert, [], rule=_rule(), log_kind="sshd")
    assert len(steps) == 1
    assert steps[0].total == 1
    text = " ".join([steps[0].summary, steps[0].explanation, *steps[0].chain])
    assert "근거" in text
    empty_html = render_lecture_empty_html()
    assert "근거" in empty_html

    # unreadable timestamp (no time field) should not raise and still produce a step
    bad = Record(line_number=7, kind="sshd 실패", fields={"srcip": "192.0.2.10"}, raw="broken line")
    bad_steps = build_incident_lecture(
        _alert((7,)),
        [bad],
        rule=_rule(),
        log_kind="sshd",
        settings=TimeSettings(log_tz="Asia/Seoul", sshd_year=2023),
    )
    assert len(bad_steps) == 1
    assert bad_steps[0].when is None
    assert bad_steps[0].when_text == "시각 정보 없음"


def test_render_lecture_step_html_escapes_untrusted_fields():
    xss = "<script>alert(1)</script><img src=x onerror=alert(1)>"
    record = Record(
        line_number=1,
        kind="sshd 실패",
        fields={"time": "06:55:01", "srcip": "192.0.2.10"},
        raw=f"Dec 10 06:55:01 host sshd[1]: {xss}",
    )
    packet = _packet_record(5, "1702158901.0", summary=xss)
    alert = _alert((1,), track_value=f"192.0.2.10{xss}", msg=xss, next_steps=xss, why=xss, caution=xss)
    rule = Rule(
        id="R-XSS",
        version=1,
        target="sshd",
        conditions=(),
        count=1,
        seconds=60,
        track="srcip",
        level="중간",
        category="테스트",
        msg=xss,
        why=xss,
        next_steps=xss,
        caution=xss,
    )
    steps = build_incident_lecture(
        alert,
        [record],
        rule=rule,
        packet_records=[packet],
        log_kind="sshd",
        settings=TimeSettings(log_tz="Asia/Seoul", sshd_year=2023, window_seconds=5),
    )

    html = render_lecture_step_html(steps[0])
    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img" in html


def test_app_shows_lecture_and_navigates_steps():
    sample = ROOT / ".samples" / "OpenSSH_2k.log"
    if not sample.is_file():
        import pytest

        pytest.skip("sample unavailable: OpenSSH_2k.log")
    app = AppTest.from_file(str(ROOT / "app.py")).run()
    app = app.file_uploader[0].set_value(("OpenSSH_2k.log", sample.read_bytes(), "text/plain")).run(timeout=30)
    app = app.number_input[0].set_value(2023).run(timeout=30)

    html = [m.value for m in app.markdown if isinstance(m.value, str)]
    assert any("elpa-lecture-step" in v and "STEP 1/" in v for v in html)

    prev_buttons = [b for b in app.button if b.key == "log_alert_lecture_prev_0"]
    next_buttons = [b for b in app.button if b.key == "log_alert_lecture_next_0"]
    assert len(prev_buttons) == 1 and prev_buttons[0].disabled is True
    assert len(next_buttons) == 1 and next_buttons[0].disabled is False

    app = next_buttons[0].click().run(timeout=30)
    html = [m.value for m in app.markdown if isinstance(m.value, str)]
    assert any("STEP 2/" in v for v in html)

    prev_buttons = [b for b in app.button if b.key == "log_alert_lecture_prev_0"]
    assert prev_buttons and prev_buttons[0].disabled is False
    app = prev_buttons[0].click().run(timeout=30)
    html = [m.value for m in app.markdown if isinstance(m.value, str)]
    assert any("STEP 1/" in v for v in html)
