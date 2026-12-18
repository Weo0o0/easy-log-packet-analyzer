from pathlib import Path

from streamlit.testing.v1 import AppTest

from elpa.dissector import dissect_record, render_dissector_html
from elpa.models import Record

ROOT = Path(__file__).resolve().parents[1]

SSHD_FAIL_RAW = (
    "Dec 10 06:55:48 server sshd[24200]: "
    "Failed password for invalid user admin from 203.0.113.10 port 12345 ssh2"
)
ACCESS_RAW = (
    '198.51.100.20 - - [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.0" 200 2326'
)


def test_sshd_fail_dissect_and_render():
    record = Record(
        line_number=1,
        kind="sshd 실패",
        fields={
            "invalid": "invalid user ",
            "user": "admin",
            "srcip": "203.0.113.10",
            "srcport": "12345",
        },
        raw=SSHD_FAIL_RAW,
    )

    pieces = dissect_record(record)

    assert [p.number for p in pieces] == list(range(1, len(pieces) + 1))
    labels = [p.label for p in pieces]
    assert "시각" in labels
    assert "출발지 IP" in labels
    assert "사용자" in labels
    by_label = {p.label: p.text for p in pieces}
    assert by_label["시각"] == "Dec 10 06:55:48"
    assert by_label["출발지 IP"] == "203.0.113.10"
    assert by_label["사용자"] == "admin"

    html = render_dissector_html(record)
    assert "로그/패킷 한 줄 해부실" in html
    assert "①" in html and "②" in html and "③" in html


def test_access_log_dissect_has_ip_method_status():
    record = Record(
        line_number=1,
        kind="access.log",
        fields={
            "srcip": "198.51.100.20",
            "time": "10/Oct/2000:13:55:36 -0700",
            "method": "GET",
            "path": "/index.html",
            "status": "200",
            "bytes": "2326",
        },
        raw=ACCESS_RAW,
    )

    pieces = dissect_record(record)
    by_label = {p.label: p.text for p in pieces}

    assert by_label["출발지 IP"] == "198.51.100.20"
    assert by_label["요청 방법"] == "GET"
    assert by_label["응답 상태"] == "200"


def test_evtx_empty_raw_no_exception_and_has_time_eventid():
    record = Record(
        line_number=3,
        kind="evtx",
        fields={"time": "2024-01-01 00:00:00", "EventID": "4625", "TargetUserName": "user1"},
        raw="",
    )

    pieces = dissect_record(record)
    by_label = {p.label: p.text for p in pieces}

    assert by_label["시각"] == "2024-01-01 00:00:00"
    assert by_label["이벤트 ID"] == "4625"
    html = render_dissector_html(record)
    assert "로그/패킷 한 줄 해부실" in html


def test_packet_line_number_raw_has_src_dst_protocol():
    record = Record(
        line_number=7,
        kind="DNS",
        fields={
            "time": "2024-01-01 00:00:01",
            "src": "192.0.2.1",
            "dst": "198.51.100.2",
            "sport": "53000",
            "dport": "53",
            "protocol": "DNS",
            "transport": "UDP",
            "length": "74",
            "summary": "Eth / IP / UDP / DNS Qry",
        },
        raw="7",
    )

    pieces = dissect_record(record)
    by_label = {p.label: p.text for p in pieces}

    assert by_label["출발지"] == "192.0.2.1"
    assert by_label["목적지"] == "198.51.100.2"
    assert by_label["프로토콜"] == "DNS"
    html = render_dissector_html(record)
    assert "①" in html


def test_empty_and_unknown_no_exception():
    empty = Record(line_number=1, kind="unknown", fields={}, raw="")
    unknown = Record(line_number=2, kind="mystery", fields={}, raw="weird line")

    assert dissect_record(empty) == []
    empty_html = render_dissector_html(empty)
    assert "이 줄은 나눠서 보여 줄 내용이 없어요." in empty_html

    unknown_html = render_dissector_html(unknown)
    assert "로그/패킷 한 줄 해부실" in unknown_html
    assert "weird line" in unknown_html


def test_xss_is_escaped():
    payload_raw = "<script>alert(1)</script> from 203.0.113.10 <img src=x onerror=alert(1)>"
    cases = [
        Record(
            line_number=1,
            kind="sshd 실패",
            fields={
                "invalid": "",
                "user": "<img src=x onerror=alert(1)>",
                "srcip": "203.0.113.10",
                "srcport": "22",
            },
            raw=payload_raw,
        ),
        Record(
            line_number=2,
            kind="access.log",
            fields={
                "srcip": "192.0.2.5",
                "time": "10/Oct/2000:13:55:36 -0700",
                "method": "GET",
                "path": "/<script>alert(1)</script>",
                "status": "200",
                "bytes": "1",
            },
            raw='192.0.2.5 - - [10/Oct/2000:13:55:36 -0700] "GET /<script>alert(1)</script> HTTP/1.0" 200 1',
        ),
        Record(
            line_number=3,
            kind="DNS",
            fields={
                "src": "192.0.2.1",
                "dst": "198.51.100.2",
                "protocol": "<script>alert(1)</script>",
                "summary": "<img src=x onerror=alert(1)>",
            },
            raw="3",
        ),
    ]

    for record in cases:
        html = render_dissector_html(record)
        assert "<script" not in html
        assert "<img" not in html
        assert "&lt;script" in html or "&lt;img" in html


def test_very_long_raw_is_truncated_safely():
    long_raw = "A" * 5000
    record = Record(
        line_number=1,
        kind="sshd",
        fields={"message": long_raw},
        raw=long_raw,
    )

    html = render_dissector_html(record)

    assert "로그/패킷 한 줄 해부실" in html
    assert "…(생략)" in html
    assert len(html) < len(long_raw) + 5000


def _table_key(app: AppTest, table: str) -> str:
    version = app.session_state.get(f"{table}_version", 0)
    return table if version == 0 else f"{table}_{version}"


def test_app_basic_run_and_optional_selection():
    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)
    assert not app.exception

    sshd_bytes = (SSHD_FAIL_RAW + "\n").encode()
    app.file_uploader[0].set_value(("sample.log", sshd_bytes, "application/octet-stream"))
    app = app.run(timeout=30)
    assert not app.exception

    app.session_state["sub_log"] = "표"
    app = app.run(timeout=30)
    key = _table_key(app, "log_table")
    if key in app.session_state or any(getattr(w, "key", None) == key for w in getattr(app, "dataframe", [])):
        app.session_state[key] = {"selection": {"rows": [0], "columns": [], "cells": []}}
        app = app.run(timeout=30)
        assert not app.exception
        markdown = [item.value for item in app.markdown]
        assert any("elpa-dissect" in m for m in markdown)
        assert any("elpa-layer-help" in m for m in markdown)
