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
        "/api/analyze/upload", files={"log_file": ("auth.log", b"Feb 25 10:00:00 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n")}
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
        "filters": [{"field": "src", "value": "1.2.3.4"}], "filename": "a.pcap"
    })
    assert translated.status_code == 200
    csv = client.post("/api/export/csv", json={"scenario_id": "ssh_repeated_fail"})
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv; charset=utf-8")
    formula_csv = client.post("/api/export/csv", json={
        "scenario_id": "ssh_repeated_fail", "columns": ["=CMD()"]
    })
    assert b"'=CMD()" in formula_csv.content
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
