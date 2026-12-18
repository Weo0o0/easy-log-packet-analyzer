from __future__ import annotations

import tempfile

from fastapi.testclient import TestClient

from backend import main


client = TestClient(main.app)


def test_health_scenarios_and_scenario_analysis():
    assert client.get("/api/health").json() == {"status": "ok"}
    scenarios = client.get("/api/scenarios").json()
    ssh = next(item for item in scenarios if item["id"] == "ssh_repeated_fail")
    assert ssh["line_count"] and ssh["packet_count"] and "ips" in ssh
    result = client.post("/api/analyze/scenario/ssh_repeated_fail")
    assert result.status_code == 200
    data = result.json()
    assert data["records"] and data["alerts"] and data["timeline"]
    assert all("record_id" in item for item in data["records"])
    assert all("alert_id" in item and "verdict" in item for item in data["alerts"])
    assert client.post("/api/analyze/scenario/missing").status_code == 404


def test_upload_rejects_missing_files_and_oversize():
    assert client.post("/api/analyze/upload").status_code == 400
    response = client.post(
        "/api/analyze/upload", files={"log_file": ("x.log", b"x" * (main.MAX_FILE_BYTES + 1))}
    )
    assert response.status_code == 413


def test_upload_cleans_temporary_files(monkeypatch, tmp_path):
    created = []
    real_named_temp = tempfile.NamedTemporaryFile

    def named_temp(*args, **kwargs):
        kwargs["dir"] = tmp_path
        handle = real_named_temp(*args, **kwargs)
        created.append(handle.name)
        return handle

    monkeypatch.setattr(main.tempfile, "NamedTemporaryFile", named_temp)
    response = client.post(
        "/api/analyze/upload",
        files={"log_file": ("auth.log", b"Feb 25 10:00:00 host sshd[1]: Failed password for root from 192.0.2.10 port 22 ssh2\n")},
    )
    assert response.status_code == 200
    assert created and all(not __import__("pathlib").Path(path).exists() for path in created)


def test_dissect_evidence_translation_glossary_and_exports():
    data = client.post("/api/analyze/scenario/ssh_repeated_fail").json()
    log_record = next(item for item in data["records"] if item["source"] == "log")
    assert client.get(
        f"/api/records/{log_record['record_id']}/dissect?scenario_id=ssh_repeated_fail"
    ).status_code == 200
    assert client.post("/api/records/dissect", json={"record": {
        "line_number": 1, "kind": "sshd 실패", "fields": {}, "raw": "Failed password"
    }}).status_code == 200
    alert = data["alerts"][0]
    assert client.get(
        f"/api/alerts/{alert['alert_id']}/evidence?scenario_id=ssh_repeated_fail"
    ).status_code == 200
    assert client.post("/api/alerts/evidence", json={
        "alert_id": alert["alert_id"], "scenario_id": "ssh_repeated_fail"
    }).status_code == 200
    assert isinstance(client.get("/api/glossary").json(), dict)
    translated = client.post("/api/query/translate", json={
        "filters": [{"field": "src", "value": "192.0.2.10"}], "filename": "a.pcap"
    })
    assert translated.status_code == 200
    csv = client.post("/api/export/csv", json={"scenario_id": "ssh_repeated_fail"})
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv; charset=utf-8")
    formula_csv = client.post("/api/export/csv", json={
        "scenario_id": "ssh_repeated_fail", "columns": ["=CMD()", "+1+1", "-2+2", "@SUM(A1:A2)"]
    })
    for token in (b"'=CMD()", b"'+1+1", b"'-2+2", b"'@SUM(A1:A2)"):
        assert token in formula_csv.content
    note = client.post("/api/export/note", json={"scenario_id": "ssh_repeated_fail"})
    assert note.status_code == 200 and note.headers["content-type"].startswith("text/markdown")


def test_cors_whitelist_and_wildcard_exclusion():
    allowed = client.options("/api/health", headers={
        "Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"
    })
    denied = client.options("/api/health", headers={
        "Origin": "https://untrusted.example", "Access-Control-Request-Method": "GET"
    })
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert "access-control-allow-origin" not in denied.headers
    assert "*" not in main._origins
    assert main._parse_cors_origins("*, https://*.example.com, null, http://localhost:5173/") == [
        "http://localhost:5173"
    ]


def test_pr1_integration_verdict_and_srcip_translation():
    res = client.post("/api/analyze/scenario/ssh_repeated_fail")
    assert res.status_code == 200
    data = res.json()
    assert data["packet_name"] == "ssh_repeated_fail.pcap"
    first_alert = data["alerts"][0]
    assert first_alert["verdict"] == "후속 성공 없음"
    assert first_alert["verdict_reason"].strip()

    translated = client.post("/api/query/translate", json={
        "filters": [{"field": "srcip", "op": "==", "value": "203.0.113.50"}],
        "filename": "ssh_repeated_fail.pcap",
    })
    assert translated.status_code == 200
    body = translated.json()
    assert body["wireshark"] == "ip.src == 203.0.113.50"
    assert body["tshark"] and body["tshark"] != "번역 없음"


def test_upload_security_validation_and_streaming_cleanup(monkeypatch, tmp_path):
    # Invalid / negative Content-Length rejected before parsing
    for bad_len in ("-1", "abc", "+5", ""):
        r = client.post("/api/analyze/upload", headers={"content-length": bad_len})
        assert r.status_code == 400

    # Input validation: log_type, window_seconds, log_tz, traversal/NUL filenames
    sample = {"log_file": ("auth.log", b"Jan 15 09:00:01 s sshd[1]: Failed password for root from 203.0.113.50 port 22 ssh2\n")}
    assert client.post("/api/analyze/upload", files=sample, data={"log_type": "invalid"}).status_code == 400
    assert client.post("/api/analyze/upload", files=sample, data={"window_seconds": "0"}).status_code == 400
    assert client.post("/api/analyze/upload", files=sample, data={"window_seconds": "61"}).status_code == 400
    assert client.post("/api/analyze/upload", files=sample, data={"log_tz": "Mars/Phobos"}).status_code == 400
    assert client.post("/api/analyze/upload", files=sample, data={"log_tz": "../etc/passwd"}).status_code == 400
    for bad_name in ("../evil.log", "dir/evil.log", r"dir\evil.log"):
        r = client.post("/api/analyze/upload", files={"log_file": (bad_name, b"hello\n")})
        assert r.status_code == 400
    nul_body = (
        b"--elpa-nul\r\n"
        b'Content-Disposition: form-data; name="log_file"; filename="evil\x00.log"\r\n'
        b"Content-Type: text/plain\r\n\r\nhello\n\r\n--elpa-nul--\r\n"
    )
    assert client.post(
        "/api/analyze/upload",
        content=nul_body,
        headers={"content-type": "multipart/form-data; boundary=elpa-nul"},
    ).status_code == 400

    # Streaming cap cuts off mid-read and unlinks temp file
    created = []
    real_named_temp = tempfile.NamedTemporaryFile

    def named_temp(*args, **kwargs):
        kwargs["dir"] = tmp_path
        handle = real_named_temp(*args, **kwargs)
        created.append(handle.name)
        return handle

    monkeypatch.setattr(main.tempfile, "NamedTemporaryFile", named_temp)
    monkeypatch.setattr(main, "MAX_FILE_BYTES", 512)
    boundary = "elpa-stream-boundary"
    part = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="log_file"; filename="big.log"\r\n'
        "Content-Type: text/plain\r\n\r\n"
        + ("a" * 600)
        + f"\r\n--{boundary}--\r\n"
    ).encode()

    def stream_chunks():
        for i in range(0, len(part), 128):
            yield part[i : i + 128]

    res = client.post(
        "/api/analyze/upload",
        content=stream_chunks(),
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    assert res.status_code == 413
    assert "10MB" in res.json()["detail"]
    assert created and all(not __import__("pathlib").Path(p).exists() for p in created)


def test_json_endpoints_reject_malformed_and_oversize_without_stacktrace():
    for path, payload in (
        ("/api/records/dissect", {"record": {"line_number": 1, "kind": "sshd", "fields": "not-dict"}}),
        ("/api/records/dissect", {"record": {"line_number": 1, "kind": "sshd", "raw": "x" * 20000}}),
        ("/api/records/dissect", {"scenario_id": ["bad"], "record_id": "log:1"}),
        ("/api/alerts/evidence", {"scenario_id": ["bad"], "alert_id": "R-001:1"}),
        ("/api/query/translate", {"filters": [{"field": "srcip", "value": "203.0.113.50"}] * 100}),
        ("/api/export/csv", {"scenario_id": "ssh_repeated_fail", "source": "bad"}),
        ("/api/export/csv", {"scenario_id": "ssh_repeated_fail", "columns": 123}),
        ("/api/export/note", {"scenario_id": "ssh_repeated_fail", "filters": "not-list"}),
    ):
        res = client.post(path, json=payload)
        assert res.status_code == 400
        assert "Traceback" not in res.text

    big_json = client.post(
        "/api/records/dissect",
        content=b"{}",
        headers={"content-type": "application/json", "content-length": str(main._MAX_JSON_BYTES + 1)},
    )
    assert big_json.status_code == 413


def test_analyze_scenario_time_query_validation():
    for bad_tz in ("Asia", "Etc", "", "../etc/passwd", "/etc/passwd", "Mars/Phobos", "a" * 65):
        res = client.post("/api/analyze/scenario/ssh_repeated_fail", params={"log_tz": bad_tz})
        assert res.status_code == 400
    assert client.post("/api/analyze/scenario/ssh_repeated_fail", params={"log_tz": "UTC"}).status_code == 200

    for bad_year in (1969, 2101):
        assert client.post("/api/analyze/scenario/ssh_repeated_fail", params={"sshd_year": bad_year}).status_code == 400
    for ok_year in (1970, 2100):
        assert client.post("/api/analyze/scenario/ssh_repeated_fail", params={"sshd_year": ok_year}).status_code == 200

    for bad_win in (-1, 0, 61):
        assert client.post("/api/analyze/scenario/ssh_repeated_fail", params={"window_seconds": bad_win}).status_code == 400
    for ok_win in (1, 60):
        assert client.post("/api/analyze/scenario/ssh_repeated_fail", params={"window_seconds": ok_win}).status_code == 200
