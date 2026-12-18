from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import dpkt

from elpa.conversations import build_conversations
from elpa.rules import evaluate_rules
from elpa.timeline import build_timeline, numbers_near, TimeSettings
from elpa.pcap_reader import read_pcap
from elpa.text_reader import read_text_log


def _run_make_examples(tmp_dir: Path) -> None:
    py = sys.executable
    make_examples = Path(__file__).resolve().parents[1] / "tools" / "make_examples.py"
    subprocess.run([py, str(make_examples), str(tmp_dir)], check=True, cwd=str(tmp_dir.resolve().parents[1]))


def test_make_examples_twice_identical_pcap(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    examples_dir = repo_root / "examples"
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    out1.mkdir(parents=True, exist_ok=True)
    out2.mkdir(parents=True, exist_ok=True)

    _run_make_examples(out1)
    _run_make_examples(out2)

    pcap1 = out1 / "ssh_repeated_fail" / "ssh_repeated_fail.pcap"
    pcap2 = out2 / "ssh_repeated_fail" / "ssh_repeated_fail.pcap"

    assert pcap1.exists(), f"{pcap1} not generated"
    assert pcap2.exists(), f"{pcap2} not generated"

    b1 = pcap1.read_bytes()
    b2 = pcap2.read_bytes()
    assert b1 == b2, "ssh_repeated_fail.pcap not identical between two runs"


def test_ssh_repeated_fail_timeline_matches_authlog(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    examples_dir = repo_root / "examples"

    auth_log = examples_dir / "ssh_repeated_fail" / "auth.log"
    pcap_path = examples_dir / "ssh_repeated_fail" / "ssh_repeated_fail.pcap"

    r_sh = read_text_log(str(auth_log), "sshd")
    pr = read_pcap(str(pcap_path))
    cs = build_conversations(pr.records)
    settings = TimeSettings(log_tz="Asia/Seoul", sshd_year=2026, window_seconds=5)

    tl = build_timeline(r_sh.records, "sshd", settings)
    tp = build_timeline(pr.records, "pcap", settings)

    matched = numbers_near(tp, tl[0].when, 5) if tl else set()
    by_number = {rec.line_number: rec for rec in pr.records}
    matched_records = [by_number[n] for n in matched]
    assert len(matched_records) >= 1, "no 203.0.113.50:22 TCP packet within ±5s of auth.log timestamps"
    assert all(
        rec.fields.get("transport") == "TCP"
        and rec.fields.get("src") == "203.0.113.50"
        and rec.fields.get("dport") == "22"
        for rec in matched_records
    ), "matched packets within ±5s must be TCP from 203.0.113.50 to port 22"

    alerts = evaluate_rules(r_sh, settings=settings)
    assert len(alerts) == 1, f"expected 1 alert, got {len(alerts)}"
    assert alerts[0].track_value == "203.0.113.50"

def test_learning_yaml_matches_bundle_data():
    from elpa.learning import load_learning

    repo_root = Path(__file__).resolve().parents[1]
    examples_dir = repo_root / "examples"
    learning_path = repo_root / "learning.yaml"

    scenarios, _ = load_learning(learning_path)
    ssh_scenario = next(s for s in scenarios if s.id == "ssh_repeated_fail")

    auth_log = examples_dir / "ssh_repeated_fail" / "auth.log"
    r_sh = read_text_log(str(auth_log), "sshd")
    pr = read_pcap(str(examples_dir / "ssh_repeated_fail" / "ssh_repeated_fail.pcap"))

    assert ssh_scenario.sample == "OpenSSH_2k.log"
    assert len(r_sh.records) == 12, f"expected 12 records, got {len(r_sh.records)}"
    assert ssh_scenario.stages[0].text == "같은 출발지에서 비밀번호 로그인이 여러 번 실패합니다."
    assert (
        ssh_scenario.stages[1].text
        == "같은 출발지 IP의 Failed password 줄이 이어집니다. 번들 예시(auth.log 총 12줄)에서는 203.0.113.50 실패가 8줄이고, 공개 샘플(OpenSSH_2k.log)에서는 183.62.140.253 실패가 286줄입니다."
    )
    assert ssh_scenario.stages[2].text == "1건의 경고가 발생합니다. 같은 IP의 성공 기록이 있는지 확인합니다."
    assert len(ssh_scenario.stages[1].lines) == 1
    assert ssh_scenario.stages[2].lines[0] == "Accepted password for alice from 192.0.2.10"

    kind_counts = {}
    for rec in r_sh.records:
        kind_counts[rec.kind] = kind_counts.get(rec.kind, 0) + 1
    assert kind_counts.get("sshd 실패", 0) == 8, f"expected 8 sshd 실패, got {kind_counts.get('sshd 실패', 0)}"
    assert kind_counts.get("sshd 성공", 0) == 1, f"expected 1 sshd 성공, got {kind_counts.get('sshd 성공', 0)}"

    for rec in r_sh.records:
        if rec.kind == "sshd 실패":
            assert rec.fields.get("srcip") == "203.0.113.50", (
                f"expected srcip 203.0.113.50, got {rec.fields.get('srcip')}"
            )