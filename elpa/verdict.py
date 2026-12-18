"""P0-2: automatic per-alert compromise verdict evaluation."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import replace

from elpa.conversations import Conversation
from elpa.models import Record
from elpa.rules import Alert
from elpa.timeline import TimeSettings, record_time

VERDICT_SUSPECTED = "침해 의심 (성공 확인)"
VERDICT_NO_SUCCESS = "후속 성공 없음"
VERDICT_NEED_CHECK = "추가 확인 필요"

_DISCLAIMER = "참고용 자동 판단이며 최종 판단은 사람이 합니다."
# leap year so syslog "Feb 29" lines still parse when comparing relative order
_TIME_SETTINGS = TimeSettings(log_tz="Asia/Seoul", sshd_year=2024)
_SSHD_SUCCESS_KIND = "sshd 성공"


def _with_disclaimer(detail: str) -> str:
    return f"{detail} ({_DISCLAIMER})"


def _endpoint_ip(endpoint: str) -> str:
    ep = endpoint.strip()
    if not ep:
        return ""
    if ep.startswith("[") and "]:" in ep:
        return ep[1 : ep.index("]:")]
    try:
        ipaddress.ip_address(ep)
        return ep
    except ValueError:
        pass
    if ":" in ep:
        return ep.rsplit(":", 1)[0]
    return ep


def _is_valid_status(value: str | None) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip()
    return len(s) == 3 and s.isdigit()


def _eval_r001(
    alert: Alert, log_records: Sequence[Record]
) -> tuple[str, tuple[int, ...], str]:
    if not alert.evidence or not alert.track_value:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer("경고 근거 또는 출발지 IP가 없어 후속 성공을 판단할 수 없습니다."),
        )

    by_line = {rec.line_number: rec for rec in log_records}
    last_line = max(alert.evidence)
    last_rec = by_line.get(last_line)
    if last_rec is None:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"마지막 근거 줄({last_line}번)을 로그에서 찾지 못해 앞뒤를 판단할 수 없습니다."
            ),
        )

    same_ip_successes = [
        rec
        for rec in log_records
        if rec.kind == _SSHD_SUCCESS_KIND
        and rec.fields.get("srcip") == alert.track_value
    ]
    if not same_ip_successes:
        return (
            VERDICT_NO_SUCCESS,
            (),
            _with_disclaimer(
                f"출발지 {alert.track_value}의 SSH 로그인 성공 기록이 확인되지 않았습니다."
            ),
        )

    last_time = record_time(last_rec, "sshd", _TIME_SETTINGS)
    if last_time is None:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"마지막 근거 줄({last_line}번)의 시각을 읽지 못해 성공 기록과의 앞뒤를 판단할 수 없습니다."
            ),
        )

    after_lines: list[int] = []
    has_untimed = False
    for rec in same_ip_successes:
        succ_time = record_time(rec, "sshd", _TIME_SETTINGS)
        if succ_time is None:
            has_untimed = True
            continue
        if (succ_time, rec.line_number) > (last_time, last_line):
            after_lines.append(rec.line_number)

    if after_lines:
        evidence = tuple(after_lines)
        return (
            VERDICT_SUSPECTED,
            evidence,
            _with_disclaimer(
                f"마지막 실패({last_line}번 줄) 이후 같은 IP({alert.track_value})의 SSH 로그인 성공 {len(evidence)}건이 확인되었습니다."
            ),
        )
    if has_untimed:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"출발지 {alert.track_value}의 SSH 성공 줄 시각을 읽지 못해 앞뒤를 판단할 수 없습니다."
            ),
        )
    return (
        VERDICT_NO_SUCCESS,
        (),
        _with_disclaimer(
            f"마지막 실패({last_line}번 줄) 이후 같은 IP({alert.track_value})의 SSH 로그인 성공이 없습니다."
        ),
    )


def _eval_r003(
    alert: Alert, log_records: Sequence[Record]
) -> tuple[str, tuple[int, ...], str]:
    if not alert.evidence or not alert.track_value:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer("경고 근거 또는 출발지 IP가 없어 후속 응답을 판단할 수 없습니다."),
        )

    by_line = {rec.line_number: rec for rec in log_records}
    last_line = max(alert.evidence)
    last_rec = by_line.get(last_line)
    if last_rec is None:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"마지막 근거 줄({last_line}번)을 로그에서 찾지 못해 후속 응답을 판단할 수 없습니다."
            ),
        )

    evidence_set = set(alert.evidence)
    last_time = record_time(last_rec, "access", _TIME_SETTINGS)

    same_ip_records = [
        rec
        for rec in log_records
        if rec.fields.get("srcip") == alert.track_value
        and (rec.kind in ("access.log", "access") or "status" in rec.fields)
    ]

    ok_200: list[int] = []
    err_500: list[int] = []
    has_invalid_status = False

    for rec in same_ip_records:
        raw_status = rec.fields.get("status")
        valid = _is_valid_status(raw_status)
        if not valid:
            has_invalid_status = True

        if rec.line_number in evidence_set:
            continue

        rec_time = record_time(rec, "access", _TIME_SETTINGS)
        if last_time is not None and rec_time is not None:
            is_after = (rec_time, rec.line_number) > (last_time, last_line)
        else:
            is_after = rec.line_number > last_line

        if not is_after or not valid:
            continue

        code = raw_status.strip()  # type: ignore[union-attr]
        if code == "200":
            ok_200.append(rec.line_number)
        elif code == "500":
            err_500.append(rec.line_number)

    if ok_200:
        evidence = tuple(ok_200)
        return (
            VERDICT_SUSPECTED,
            evidence,
            _with_disclaimer(
                f"마지막 404({last_line}번 줄) 이후 같은 IP({alert.track_value})에 200 성공 응답 {len(evidence)}건이 확인되었습니다."
            ),
        )
    if err_500:
        evidence = tuple(err_500)
        return (
            VERDICT_NEED_CHECK,
            evidence,
            _with_disclaimer(
                f"후속 200 응답은 없으나 서버 오류(500) 응답 {len(evidence)}건이 있어 추가 확인이 필요합니다."
            ),
        )
    if has_invalid_status:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"출발지 {alert.track_value}의 응답 중 상태 코드가 비어 있거나 판독할 수 없는 기록이 있습니다."
            ),
        )
    return (
        VERDICT_NO_SUCCESS,
        (),
        _with_disclaimer(
            f"마지막 404({last_line}번 줄) 이후 같은 IP({alert.track_value})의 200 또는 500 응답이 없습니다."
        ),
    )


def _eval_r002(
    alert: Alert, conversations: Sequence[Conversation]
) -> tuple[str, tuple[int, ...], str]:
    if not alert.track_value:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer("출발지 IP가 없어 대화 성립 여부를 판단할 수 없습니다."),
        )

    matched = [
        conv
        for conv in conversations
        if _endpoint_ip(conv.a) == alert.track_value
    ]
    if not matched:
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"출발지 {alert.track_value}의 대화 기록이 없어 연결 성립 여부를 판단할 수 없습니다."
            ),
        )

    sf_convs = [conv for conv in matched if conv.state == "SF"]
    if sf_convs:
        evidence = tuple(
            dict.fromkeys(
                conv.packet_numbers[0]
                for conv in sf_convs
                if conv.packet_numbers
            )
        )
        return (
            VERDICT_SUSPECTED,
            evidence,
            _with_disclaimer(
                f"출발지 {alert.track_value}의 대화 중 연결 성립(SF) {len(sf_convs)}건이 확인되었습니다."
            ),
        )

    if any(conv.state in ("", "OTH") or not conv.b.strip() for conv in matched):
        return (
            VERDICT_NEED_CHECK,
            (),
            _with_disclaimer(
                f"출발지 {alert.track_value}의 대화에서 응답 방향 또는 연결 상태를 확인할 수 없습니다."
            ),
        )

    return (
        VERDICT_NO_SUCCESS,
        (),
        _with_disclaimer(
            f"출발지 {alert.track_value}의 대화 {len(matched)}건 중 연결 성립(SF)이 없습니다."
        ),
    )


def evaluate_verdict(
    alert: Alert,
    log_records: Sequence[Record] = (),
    conversations: Sequence[Conversation] = (),
) -> tuple[str, tuple[int, ...], str]:
    """Compute (verdict, verdict_evidence, verdict_reason) for a single Alert."""
    if alert.rule_id == "R-001":
        return _eval_r001(alert, log_records)
    if alert.rule_id == "R-003":
        return _eval_r003(alert, log_records)
    if alert.rule_id == "R-002":
        return _eval_r002(alert, conversations)
    return (
        VERDICT_NEED_CHECK,
        (),
        _with_disclaimer(
            f"규칙 {alert.rule_id or '(미지정)'}에 대한 자동 판정 기준이 없어 직접 확인이 필요합니다."
        ),
    )


def attach_verdicts(
    alerts: Sequence[Alert],
    log_records: Sequence[Record] = (),
    conversations: Sequence[Conversation] = (),
) -> list[Alert]:
    """Return new Alert instances populated with verdict fields."""
    out: list[Alert] = []
    for alert in alerts:
        verdict, evidence, reason = evaluate_verdict(
            alert, log_records=log_records, conversations=conversations
        )
        out.append(
            replace(
                alert,
                verdict=verdict,
                verdict_evidence=evidence,
                verdict_reason=reason,
            )
        )
    return out
