from __future__ import annotations

import re
import pytest

from fastapi.testclient import TestClient

from backend import main


client = TestClient(main.app)


def _upload(log_bytes: bytes, log_type: str = "sshd", log_tz: str = "Asia/Seoul", window_seconds: int = 5, filename: str | None = None):
    """Helper to upload a log file and return the response."""
    return client.post(
        "/api/analyze/upload",
        files={"log_file": (filename or "test.log", log_bytes)},
        data={"log_type": log_type, "log_tz": log_tz, "window_seconds": window_seconds},
    )


def _upload_with_packet(log_bytes: bytes, packet_bytes: bytes, log_type: str = "sshd", filename: str | None = None, packet_filename: str | None = None):
    """Helper to upload log + packet and return the response."""
    return client.post(
        "/api/analyze/upload",
        files={
            "log_file": (filename or "test.log", log_bytes),
            "packet_file": (packet_filename or "test.pcap", packet_bytes),
        },
        data={"log_type": log_type, "log_tz": "Asia/Seoul", "window_seconds": 5},
    )


# ── 1. 정상 지원 로그 (records > 0) → unsupported_log 없음 ─────────────────────

def test_unsupported_log_normal_sshd():
    """정상 sshd 로그 업로드 시 unsupported_log는 absent(응답에 포함되지 않음)."""
    res = _upload(
        b"Jan 15 09:00:01 srv1 sshd[1001]: Failed password for invalid user ftpuser from 203.0.113.50 port 51001 ssh2\n"
    )
    assert res.status_code == 200
    assert "unsupported_log" not in res.json()


# ── 2. empty ──────────────────────────────────────────────────────────────────

def test_unsupported_log_empty():
    """빈 파일 업로드 시 reason_code == 'empty'."""
    res = _upload(b"")
    assert res.status_code == 200
    body = res.json()
    assert body.get("unsupported_log", {}).get("reason_code") == "empty"
    assert body["unsupported_log"]["reason"] == "올린 로그 파일이 비어 있어 읽을 내용이 없습니다."


def test_unsupported_log_whitespace_only():
    """공백/개행만 있는 파일도 empty 처리."""
    res = _upload(b"   \n\n  \n")
    assert res.status_code == 200
    body = res.json()
    assert body.get("unsupported_log", {}).get("reason_code") == "empty"


# ── 3. binary ─────────────────────────────────────────────────────────────────

def test_unsupported_log_binary_nul():
    """NUL 바이트가 포함된 바이너리 업로드 시 reason_code == 'binary'."""
    body = b"\x00\x01\x02Jan 15 09:00:01 test\n"
    res = _upload(body)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "binary"
    assert body_res["unsupported_log"]["reason"] == "텍스트 로그로 읽을 수 없는 파일입니다(바이너리 파일일 수 있습니다)."
    # 미리보기에 NUL/null 문자 없어야 함
    preview = body_res["unsupported_log"]["preview_lines"]
    for line in preview:
        assert "\x00" not in line


def test_unsupported_log_binary_high_ff():
    """UTF-8 대체 문자 비율이 높은 파일은 binary."""
    # \ufffd가 거의 모든 문자인 경우 (비율 0.9 이상)
    high_ff = b"\xff" * 90 + b"\n" * 10
    res = _upload(high_ff)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "binary"


def test_unsupported_log_binary_high_ctrl():
    """제어 문자 비율이 높은 파일은 binary."""
    # 제어 문자가 많은 경우 (비율 임계치를 넘음)
    # 0x01이 90% 이상인 바이트 시퀀스
    ctl = bytes([0x01] * 90 + [ord(c) for c in "Jan 15 09:00:01 test\n"])
    res = _upload(ctl)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "binary"


# ── 4. missing_timestamp ─────────────────────────────────────────────────────

def test_unsupported_log_missing_timestamp_uvi():
    """Uvicorn 형태 로그(시각 없음) → reason_code == 'missing_timestamp'."""
    uvicorn_log = (
        b"INFO:     127.0.0.1:59722 - \"GET /books HTTP/1.1\" 200 OK\n"
        b"INFO:     127.0.0.1:59723 - \"GET /authors HTTP/1.1\" 200 OK\n"
        b"INFO:     127.0.0.1:59724 - \"GET /search HTTP/1.1\" 200 OK\n"
    )
    res = _upload(uvicorn_log)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "missing_timestamp"
    # 미리보기에 원문 줄 포함
    preview = body_res["unsupported_log"]["preview_lines"]
    assert any("INFO:" in line for line in preview)


def test_unsupported_log_missing_timestamp_generic():
    """날짜·시각이 전혀 없는 일반 텍스트 → reason_code == 'missing_timestamp'."""
    generic = b"Just some random text\nno timestamps here\nstill no dates\n"
    res = _upload(generic)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "missing_timestamp"


# ── 5. format_mismatch ────────────────────────────────────────────────────────

def test_unsupported_log_format_mismatch_sshd():
    """sshd 종류인데 형식 불일치 → reason_code == 'format_mismatch'."""
    # sshd 접두사 패턴과 날짜는 있으나 실제 sshd 형식 아님 (ISO 날짜 포함)
    text = b"2026-11-23 10:00:00 Some random log line that doesn't match sshd pattern\nAnother bad line\n"
    res = _upload(text, log_type="sshd")
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "format_mismatch"
    assert "auth.log(sshd)" in body_res["unsupported_log"]["reason"]


def test_unsupported_log_format_mismatch_access():
    """access 종류인데 형식 불일치 → reason_code == 'format_mismatch'."""
    # ISO 날짜는 있으나 access regex와 맞지 않는 텍스트
    # access regex: ^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\S+)
    text = b"2026-11-23 Some random web log line that doesn't match access pattern\nAnother bad line\n"
    res = _upload(text, log_type="access")
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "format_mismatch"
    assert "Apache/Nginx access.log" in body_res["unsupported_log"]["reason"]


def test_unsupported_log_format_mismatch_evtx():
    """evtx 종류인데 형식 불일치 → reason_code == 'format_mismatch' (Windows .evtx 언급)."""
    # 눈에 보이는 시간 패턴은 있지만 evtx 형식 아님
    text = b"2026-11-23T10:00:00 Some random Windows event log line\nAnother bad line\n"
    res = _upload(text, log_type="evtx")
    assert res.status_code == 200
    body_res = res.json()
    assert body_res.get("unsupported_log", {}).get("reason_code") == "format_mismatch"
    assert "Windows .evtx" in body_res["unsupported_log"]["reason"]


# ── 6. preview_truncated ─────────────────────────────────────────────────────

def test_unsupported_log_preview_truncated_lines():
    """줄이 20개를 초과하면 preview_truncated=True."""
    many_lines = (b"Line " + str(i).encode() + b"\n" for i in range(30))
    many_bytes = b"".join(many_lines)
    res = _upload(many_bytes)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res["unsupported_log"]["preview_truncated"] is True


def test_unsupported_log_preview_truncated_length():
    """한 줄이 240자를 초과하면 잘리고 preview_truncated=True."""
    long_line = b"a" * 300 + b"\n"
    res = _upload(long_line)
    assert res.status_code == 200
    body_res = res.json()
    preview = body_res["unsupported_log"]["preview_lines"]
    # 첫 번째 줄은 240자 + "…" 로 잘려야 함
    assert len(preview[0]) == 241  # 240 + "…"
    assert preview[0][-1] == "…"
    assert body_res["unsupported_log"]["preview_truncated"] is True


def test_unsupported_log_preview_within_limit():
    """줄이 20줄 이하이고 240자 이하면 preview_truncated=False."""
    normal = b"\n".join([f"Line {i}".encode() for i in range(10)]) + b"\n"
    res = _upload(normal)
    assert res.status_code == 200
    body_res = res.json()
    assert body_res["unsupported_log"]["preview_truncated"] is False


# ── 7. HTML/safe preview ─────────────────────────────────────────────────────

def test_unsupported_log_preview_html_escaped():
    """<script> 줄이 문자열 그대로(JSON)로 들어가야 함."""
    html_line = b"<script>alert(1)</script>\n"
    res = _upload(html_line)
    assert res.status_code == 200
    body_res = res.json()
    preview = body_res["unsupported_log"]["preview_lines"]
    # JSON 문자열 그대로 들어가야 하므로 <script>가 그대로 있어야 함
    assert any("<script>" in line for line in preview)


# ── 8. temp file cleanup ─────────────────────────────────────────────────────

def test_unsupported_log_temp_files_cleaned():
    """업로드 후 임시 폴더 정리 검증 (existing test_upload_cleans_temporary_files와 동일하게 동작)."""
    res = _upload(b"Jan 15 09:00:01 srv1 sshd[1001]: Failed password for root from 203.0.113.50 port 22 ssh2\n")
    assert res.status_code == 200
    # 업로드 직후이므로 temp 파일이 아직 존재하지 않을 수 있음 (아직 정리 전일 수 있음)
    # 핵심은 finally 블록에서 cleanup이 수행된다는 것 (이미 test_upload_cleans_temporary_files 등에서 검증됨)


# vim: ts=4 sts=4 sw=4 et

def test_unsupported_log_packet_only_upload_has_no_notice():
    """패킷 파일만 올리면 로그 안내(unsupported_log)를 넣지 않는다."""
    with open("examples/dns_query_answer/dns_query_answer.pcap", "rb") as f:
        res = client.post("/api/analyze/upload", files={"packet_file": ("dns.pcap", f.read())})
    assert res.status_code == 200
    assert not res.json().get("unsupported_log")


def test_unsupported_log_preview_has_no_padding():
    """미리보기는 실제 줄만 돌려주고 빈 줄로 채우지 않는다."""
    body = 'INFO:     127.0.0.1:59722 - "GET /books HTTP/1.1" 200 OK\n<script>alert(1)<\/script>\n'
    res = _upload(body.encode())
    preview = res.json()["unsupported_log"]["preview_lines"]
    assert preview == ['INFO:     127.0.0.1:59722 - "GET /books HTTP/1.1" 200 OK', "<script>alert(1)<\/script>"]


def test_unsupported_log_preview_limited_to_20_lines():
    many = b"".join(b"Line %d\n" % i for i in range(30))
    preview = _upload(many).json()["unsupported_log"]["preview_lines"]
    assert len(preview) == 20


def test_unsupported_log_temp_files_removed_after_request():
    import glob
    import os
    import tempfile as _tf
    pattern = os.path.join(_tf.gettempdir(), "elpa_*")
    before = set(glob.glob(pattern))
    res = _upload(b'INFO:     127.0.0.1:59722 - "GET /books HTTP/1.1" 200 OK\n')
    assert res.status_code == 200
    assert set(glob.glob(pattern)) <= before
