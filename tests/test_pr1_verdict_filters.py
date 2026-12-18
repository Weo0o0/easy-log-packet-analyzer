"""PR1 tests for P0-2 verdict engine and P0-3 filter command translation."""

from __future__ import annotations

from pathlib import Path

from elpa.conversations import Conversation, build_conversations
from elpa.filters import (
    FilterCond,
    load_filters,
    to_awk,
    to_tshark,
    to_wireshark,
    translate_query,
)
from elpa.models import Record
from elpa.rules import Alert
from elpa.verdict import (
    VERDICT_NEED_CHECK,
    VERDICT_NO_SUCCESS,
    VERDICT_SUSPECTED,
    attach_verdicts,
    evaluate_verdict,
)

ROOT = Path(__file__).resolve().parents[1]
FILTERS_YAML = ROOT / "filters.yaml"


def _make_alert(
    rule_id: str,
    track_value: str,
    evidence: tuple[int, ...] = (1, 2, 3, 4, 5),
    *,
    wireshark_filter: str = "",
    suricata_example: str = "",
) -> Alert:
    return Alert(
        rule_id=rule_id,
        track_value=track_value,
        level="중간",
        category="테스트",
        msg="테스트 경고",
        evidence=evidence,
        confidence="근거 충분",
        confidence_reason="테스트",
        wireshark_filter=wireshark_filter,
        suricata_example=suricata_example,
    )


def _sshd_rec(line: int, kind: str, srcip: str, ts: str | None = "Dec 10 06:55:48") -> Record:
    raw = f"{ts} LabSZ sshd[100]: sample from {srcip}" if ts else f"bad-time sshd from {srcip}"
    return Record(line_number=line, kind=kind, fields={"user": "root", "srcip": srcip, "srcport": "50000"}, raw=raw)


def _access_rec(
    line: int,
    srcip: str,
    status: str | None,
    ts: str = "10/Dec/2023:06:55:48 +0900",
) -> Record:
    return Record(
        line_number=line,
        kind="access.log",
        fields={
            "srcip": srcip,
            "time": ts,
            "method": "GET",
            "path": "/admin",
            "status": status,
            "bytes": "123",
        },
        raw=f'{srcip} - - [{ts}] "GET /admin HTTP/1.1" {status or ""} 123',
    )


# --- P0-2: R-001 (sshd) ---


def test_r001_suspected_when_followup_sshd_success_after_last_evidence() -> None:
    ip = "192.0.2.10"
    records = [
        _sshd_rec(1, "sshd 실패", ip, "Dec 10 06:55:40"),
        _sshd_rec(2, "sshd 실패", ip, "Dec 10 06:55:41"),
        _sshd_rec(3, "sshd 실패", ip, "Dec 10 06:55:42"),
        _sshd_rec(4, "sshd 성공", ip, "Dec 10 06:55:42"),  # same second, later line
        _sshd_rec(5, "sshd 성공", ip, "Dec 10 06:55:50"),  # later second
        _sshd_rec(6, "sshd 성공", "198.51.100.20", "Dec 10 06:55:55"),  # other IP
    ]
    alert = _make_alert("R-001", ip, evidence=(1, 2, 3))
    verdict, evidence, reason = evaluate_verdict(alert, log_records=records)

    assert verdict == VERDICT_SUSPECTED
    assert evidence == (4, 5)
    assert "최종 판단은 사람" in reason


def test_r001_no_success_when_only_prior_or_other_ip_success() -> None:
    ip = "192.0.2.11"
    records = [
        _sshd_rec(1, "sshd 성공", ip, "Dec 10 06:55:00"),  # before evidence
        _sshd_rec(2, "sshd 실패", ip, "Dec 10 06:55:40"),
        _sshd_rec(3, "sshd 실패", ip, "Dec 10 06:55:45"),
        _sshd_rec(4, "sshd 성공", "203.0.113.5", "Dec 10 06:55:50"),  # other IP
    ]
    alert = _make_alert("R-001", ip, evidence=(2, 3))
    verdict, evidence, reason = evaluate_verdict(alert, log_records=records)

    assert verdict == VERDICT_NO_SUCCESS
    assert evidence == ()
    assert "최종 판단은 사람" in reason


def test_r001_need_check_when_timestamps_unreadable_or_missing_evidence() -> None:
    ip = "192.0.2.12"
    # Success line has unreadable timestamp
    records_bad_succ = [
        _sshd_rec(1, "sshd 실패", ip, "Dec 10 06:55:40"),
        _sshd_rec(2, "sshd 성공", ip, None),
    ]
    alert = _make_alert("R-001", ip, evidence=(1,))
    v1, e1, r1 = evaluate_verdict(alert, log_records=records_bad_succ)
    assert v1 == VERDICT_NEED_CHECK
    assert e1 == ()
    assert "최종 판단은 사람" in r1

    # Last evidence line has unreadable timestamp
    records_bad_last = [
        _sshd_rec(1, "sshd 실패", ip, None),
        _sshd_rec(2, "sshd 성공", ip, "Dec 10 06:55:50"),
    ]
    v2, e2, _ = evaluate_verdict(alert, log_records=records_bad_last)
    assert v2 == VERDICT_NEED_CHECK
    assert e2 == ()

    # Missing log records
    v3, e3, _ = evaluate_verdict(alert, log_records=())
    assert v3 == VERDICT_NEED_CHECK
    assert e3 == ()


# --- P0-2: R-003 (access.log) - all 4 cases ---


def test_r003_case1_followup_200_is_suspected() -> None:
    ip = "198.51.100.10"
    records = [
        _access_rec(1, ip, "404", "10/Dec/2023:06:55:40 +0900"),
        _access_rec(2, ip, "404", "10/Dec/2023:06:55:41 +0900"),
        _access_rec(3, ip, "500", "10/Dec/2023:06:55:42 +0900"),
        _access_rec(4, ip, "200", "10/Dec/2023:06:55:43 +0900"),
        _access_rec(5, "203.0.113.9", "200", "10/Dec/2023:06:55:44 +0900"),
    ]
    alert = _make_alert("R-003", ip, evidence=(1, 2))
    verdict, evidence, reason = evaluate_verdict(alert, log_records=records)

    assert verdict == VERDICT_SUSPECTED
    assert evidence == (4,)
    assert "200" in reason
    assert "최종 판단은 사람" in reason


def test_r003_case2_followup_500_without_200_is_need_check() -> None:
    ip = "198.51.100.11"
    records = [
        _access_rec(1, ip, "404", "10/Dec/2023:06:55:40 +0900"),
        _access_rec(2, ip, "404", "10/Dec/2023:06:55:41 +0900"),
        _access_rec(3, ip, "500", "10/Dec/2023:06:55:42 +0900"),
        _access_rec(4, ip, "500", "10/Dec/2023:06:55:43 +0900"),
    ]
    alert = _make_alert("R-003", ip, evidence=(1, 2))
    verdict, evidence, reason = evaluate_verdict(alert, log_records=records)

    assert verdict == VERDICT_NEED_CHECK
    assert evidence == (3, 4)
    assert "500" in reason
    assert "최종 판단은 사람" in reason


def test_r003_case3_no_200_or_500_with_valid_status_is_no_success() -> None:
    ip = "198.51.100.12"
    records = [
        _access_rec(1, ip, "200", "10/Dec/2023:06:55:00 +0900"),  # before evidence
        _access_rec(2, ip, "404", "10/Dec/2023:06:55:40 +0900"),
        _access_rec(3, ip, "404", "10/Dec/2023:06:55:41 +0900"),
        _access_rec(4, ip, "403", "10/Dec/2023:06:55:42 +0900"),
        _access_rec(5, ip, "404", "10/Dec/2023:06:55:43 +0900"),
    ]
    alert = _make_alert("R-003", ip, evidence=(2, 3))
    verdict, evidence, reason = evaluate_verdict(alert, log_records=records)

    assert verdict == VERDICT_NO_SUCCESS
    assert evidence == ()
    assert "최종 판단은 사람" in reason


def test_r003_case4_empty_or_unreadable_status_is_need_check() -> None:
    ip = "198.51.100.13"
    for bad_status in ("", None, "-", "abc"):
        records = [
            _access_rec(1, ip, "404", "10/Dec/2023:06:55:40 +0900"),
            _access_rec(2, ip, bad_status, "10/Dec/2023:06:55:41 +0900"),
        ]
        alert = _make_alert("R-003", ip, evidence=(1,))
        verdict, evidence, reason = evaluate_verdict(alert, log_records=records)
        assert verdict == VERDICT_NEED_CHECK
        assert evidence == ()
        assert "최종 판단은 사람" in reason


# --- P0-2: R-002 (pcap port scan) ---


def _tcp_pkt(line: int, ts: float, src: str, dst: str, sport: str, dport: str, flags: str) -> Record:
    return Record(
        line_number=line,
        kind="TCP",
        fields={
            "time": f"{ts:.6f}",
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "transport": "TCP",
            "protocol": "TCP",
            "flags": flags,
            "length": "60",
        },
        raw=str(line),
    )


def test_r002_suspected_when_sf_conversation_exists() -> None:
    src = "203.0.113.10"
    dst = "192.0.2.50"
    packets = [
        _tcp_pkt(1, 1700000001.0, src, dst, "50001", "80", "S"),
        _tcp_pkt(2, 1700000001.1, dst, src, "80", "50001", "RA"),  # REJ
        _tcp_pkt(3, 1700000002.0, src, dst, "50002", "22", "S"),
        _tcp_pkt(4, 1700000002.1, dst, src, "22", "50002", "SA"),  # SF
        _tcp_pkt(5, 1700000002.2, src, dst, "50002", "22", "A"),
    ]
    convs = build_conversations(packets)
    alert = _make_alert("R-002", src, evidence=(1, 3))
    verdict, evidence, reason = evaluate_verdict(alert, conversations=convs)

    assert verdict == VERDICT_SUSPECTED
    assert evidence == (3,)
    assert "SF" in reason
    assert "최종 판단은 사람" in reason


def test_r002_no_success_when_only_rej_and_s0() -> None:
    src = "203.0.113.11"
    dst = "192.0.2.50"
    packets = [
        _tcp_pkt(1, 1700000001.0, src, dst, "50001", "80", "S"),
        _tcp_pkt(2, 1700000001.1, dst, src, "80", "50001", "RA"),  # REJ
        _tcp_pkt(3, 1700000002.0, src, dst, "50002", "443", "S"),  # S0
    ]
    convs = build_conversations(packets)
    alert = _make_alert("R-002", src, evidence=(1, 3))
    verdict, evidence, reason = evaluate_verdict(alert, conversations=convs)

    assert verdict == VERDICT_NO_SUCCESS
    assert evidence == ()
    assert "최종 판단은 사람" in reason


def test_r002_need_check_when_no_conversations_or_indeterminate_state() -> None:
    src = "203.0.113.12"
    alert = _make_alert("R-002", src, evidence=(1, 2))

    # No matching conversations
    v1, e1, _ = evaluate_verdict(alert, conversations=())
    assert v1 == VERDICT_NEED_CHECK
    assert e1 == ()

    # OTH conversation (no SYN observed / response direction unclear)
    oth_conv = Conversation(
        uid="tcp-0",
        protocol="TCP",
        service="TCP",
        stream=0,
        a=f"{src}:50001",
        b="192.0.2.50:80",
        start="2023-11-14T22:13:20.000Z",
        duration=0.0,
        packets=1,
        bytes=60,
        state="OTH",
        history="A",
        packet_numbers=(10,),
    )
    v2, e2, _ = evaluate_verdict(alert, conversations=[oth_conv])
    assert v2 == VERDICT_NEED_CHECK
    assert e2 == ()


def test_unknown_rule_and_attach_verdicts_preserves_original_alerts() -> None:
    alert = _make_alert("R-999", "192.0.2.99", evidence=(1,))
    assert alert.verdict == ""
    assert alert.verdict_evidence == ()
    assert alert.verdict_reason == ""

    attached = attach_verdicts([alert])
    assert len(attached) == 1
    assert attached[0].verdict == VERDICT_NEED_CHECK
    assert attached[0].verdict_evidence == ()
    assert "최종 판단은 사람" in attached[0].verdict_reason
    # Original frozen Alert stays untouched
    assert alert.verdict == ""


# --- P0-3: filters.yaml + elpa/filters.py ---


def test_sshd_srcip_translates_to_wireshark_tshark_and_keeps_awk() -> None:
    table = load_filters(FILTERS_YAML)
    assert table["srcip"]["tshark_e"] == "ip.src"

    conds = [FilterCond("srcip", "==", "192.0.2.10")]
    assert to_wireshark(conds, table) == "ip.src == 192.0.2.10"
    assert (
        to_tshark(conds, table, "auth.log")
        == 'tshark -r auth.log -Y "ip.src == 192.0.2.10"'
    )
    assert to_awk(conds, table, "apache_logs") == 'awk \'$1 == "192.0.2.10"\' apache_logs'

    # IPv6 srcip switches ip.src -> ipv6.src
    assert (
        to_wireshark([FilterCond("srcip", "==", "2001:db8::10")], table)
        == "ipv6.src == 2001:db8::10"
    )


def test_translate_query_with_conds_and_untranslatable_reason() -> None:
    table = load_filters(FILTERS_YAML)

    ok = translate_query(
        [FilterCond("srcip", "==", "192.0.2.25")],
        table,
        filename="auth.log",
    )
    assert ok == {
        "wireshark": "ip.src == 192.0.2.25",
        "tshark": 'tshark -r auth.log -Y "ip.src == 192.0.2.25"',
        "awk": 'awk \'$1 == "192.0.2.25"\' auth.log',
        "suricata": None,
        "reason": None,
    }

    status_only = translate_query(
        [FilterCond("status", "==", "404")],
        table,
        filename="access.log",
    )
    assert status_only["wireshark"] is None
    assert status_only["tshark"] is None
    assert status_only["awk"] == 'awk \'$9 == "404"\' access.log'
    assert status_only["reason"] is not None
    assert "Wireshark" in status_only["reason"]

    unknown_col = translate_query(
        [FilterCond("user", "==", "admin")],
        table,
        filename="auth.log",
    )
    assert unknown_col["wireshark"] is None
    assert unknown_col["tshark"] is None
    assert unknown_col["awk"] is None
    assert unknown_col["reason"] is not None


def test_translate_query_empty_conds_fallback_to_alert_and_record() -> None:
    table = load_filters(FILTERS_YAML)

    alert = _make_alert(
        "R-001",
        "192.0.2.30",
        wireshark_filter="ip.src == 192.0.2.30 && tcp.dstport == 22",
        suricata_example='alert tcp any any -> $HOME_NET 22 (msg:"SSH"; sid:1000001;)',
    )
    from_alert = translate_query([], table, filename="capture.pcap", selected_alert=alert)
    assert from_alert["wireshark"] == "ip.src == 192.0.2.30 && tcp.dstport == 22"
    assert (
        from_alert["tshark"]
        == 'tshark -r capture.pcap -Y "ip.src == 192.0.2.30 && tcp.dstport == 22"'
    )
    assert from_alert["suricata"] == alert.suricata_example
    assert from_alert["reason"] is None

    sshd_rec = _sshd_rec(1, "sshd 실패", "198.51.100.30")
    from_sshd = translate_query([], table, filename="auth.log", selected_record=sshd_rec)
    assert from_sshd["wireshark"] == "ip.src == 198.51.100.30"
    assert from_sshd["tshark"] == 'tshark -r auth.log -Y "ip.src == 198.51.100.30"'
    assert from_sshd["awk"] is None  # sshd does not use Apache $1 awk
    assert from_sshd["reason"] is None

    access_rec = _access_rec(1, "198.51.100.31", "404")
    from_access = translate_query([], table, filename="access.log", selected_record=access_rec)
    assert from_access["wireshark"] == "ip.src == 198.51.100.31"
    assert from_access["awk"] == 'awk \'$1 == "198.51.100.31"\' access.log'
    assert from_access["reason"] is None

    pkt_rec = Record(1, "TCP", {"src": "203.0.113.30", "dst": "192.0.2.1"})
    from_pkt = translate_query([], table, filename="scan.pcap", selected_record=pkt_rec)
    assert from_pkt["wireshark"] == "ip.src == 203.0.113.30"
    assert from_pkt["tshark"] == 'tshark -r scan.pcap -Y "ip.src == 203.0.113.30"'
    assert from_pkt["reason"] is None

    # Record with no src/srcip
    msg_rec = Record(1, "sshd", {"message": "Server listening"})
    no_ip = translate_query([], table, selected_record=msg_rec)
    assert no_ip["wireshark"] is None
    assert no_ip["reason"] is not None

    # Completely empty call
    empty = translate_query([], table)
    assert empty["wireshark"] is None
    assert empty["tshark"] is None
    assert empty["awk"] is None
    assert empty["suricata"] is None
    assert empty["reason"] is not None


def test_translate_query_rejects_unsafe_characters_and_quotes_filenames() -> None:
    table = load_filters(FILTERS_YAML)

    # Injection in FilterCond value
    bad_cond = translate_query(
        [FilterCond("srcip", "==", '192.0.2.1"; id #')],
        table,
        filename="auth.log",
    )
    assert bad_cond["wireshark"] is None
    assert bad_cond["tshark"] is None
    assert bad_cond["awk"] is None
    assert bad_cond["reason"] is not None

    # Injection in selected_record srcip
    bad_rec = _sshd_rec(1, "sshd 실패", "192.0.2.1; rm -rf /")
    res_rec = translate_query([], table, filename="auth.log", selected_record=bad_rec)
    assert res_rec["wireshark"] is None
    assert res_rec["tshark"] is None
    assert res_rec["reason"] is not None

    # Injection in selected_alert.wireshark_filter
    bad_alert = _make_alert(
        "R-001",
        "192.0.2.1",
        wireshark_filter='ip.src == 192.0.2.1"; $(id)',
    )
    res_alert = translate_query([], table, filename="cap.pcap", selected_alert=bad_alert)
    assert res_alert["wireshark"] is None
    assert res_alert["tshark"] is None
    assert res_alert["reason"] is not None

    # Filename quoting & NUL byte rejection
    quoted = translate_query(
        [FilterCond("srcip", "==", "192.0.2.40")],
        table,
        filename="my log; id.pcap",
    )
    assert quoted["tshark"] == 'tshark -r \'my log; id.pcap\' -Y "ip.src == 192.0.2.40"'

    nul_file = translate_query(
        [FilterCond("srcip", "==", "192.0.2.40")],
        table,
        filename="bad\x00.pcap",
    )
    assert nul_file["tshark"] is None
    assert nul_file["awk"] is None
    assert nul_file["reason"] is not None
