"""Step 8.5: scenario learning data, cards, stages, and escaping."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from elpa.learning import LearningScenario, LearningStage, load_learning

ROOT = Path(__file__).resolve().parents[1]
LEARNING_YAML = ROOT / "learning.yaml"
SAMPLES = Path.home() / "orca/easy-log-packet-analyzer/.samples"


def _scenario(scenario_id: str, kinds: tuple[str, ...] = ("cause", "evidence", "result")):
    return {
        "id": scenario_id,
        "title": f"{scenario_id} 제목",
        "sample": "샘플",
        "example_only": False,
        "stages": [
            {"kind": kind, "title": kind, "text": f"{kind} 내용"} for kind in kinds
        ],
    }


def _write_learning(tmp_path: Path, scenarios: list[dict]) -> Path:
    path = tmp_path / "learning.yaml"
    path.write_text(
        yaml.safe_dump({"scenarios": scenarios}, allow_unicode=True), encoding="utf-8"
    )
    return path


def test_learning_data_classes_match_design():
    stage = LearningStage("cause", "원인", "설명", ("줄",))
    scenario = LearningScenario("id", "제목", "샘플", False, (stage,))

    assert (stage.kind, stage.title, stage.text, stage.lines) == (
        "cause",
        "원인",
        "설명",
        ("줄",),
    )
    assert (scenario.id, scenario.title, scenario.sample, scenario.example_only) == (
        "id",
        "제목",
        "샘플",
        False,
    )
    assert scenario.stages == (stage,)


def test_learning_yaml_has_four_ordered_three_stage_scenarios():
    scenarios, notices = load_learning(LEARNING_YAML)

    assert notices == []
    assert [scenario.id for scenario in scenarios] == [
        "ssh_repeated_fail",
        "dns_query_answer",
        "web_404",
        "udp_one_side",
    ]
    for scenario in scenarios:
        assert isinstance(scenario, LearningScenario)
        assert [stage.kind for stage in scenario.stages] == [
            "cause",
            "evidence",
            "result",
        ]
        assert all(isinstance(stage, LearningStage) for stage in scenario.stages)

    example = next(item for item in scenarios if item.id == "udp_one_side")
    assert example.example_only is True
    assert example.sample == "교육용 예시"
    assert all(not item.example_only for item in scenarios if item.id != "udp_one_side")


def test_invalid_scenario_is_skipped_with_one_notice(tmp_path):
    path = _write_learning(
        tmp_path,
        [
            _scenario("one"),
            _scenario("two"),
            _scenario("three"),
            _scenario("bad", kinds=("cause", "evidence")),
        ],
    )

    scenarios, notices = load_learning(path)

    assert [item.id for item in scenarios] == ["one", "two", "three"]
    assert len(notices) == 1


@pytest.mark.parametrize(
    "stages",
    [
        (
            {"kind": "evidence", "title": "생기는 패킷", "text": "내용"},
            {"kind": "cause", "title": "원인", "text": "내용"},
            {"kind": "result", "title": "결과", "text": "내용"},
        ),
        (
            {"kind": "cause", "title": "원인", "text": "내용"},
            {"kind": "evidence", "title": "생기는 패킷", "text": "내용"},
        ),
    ],
)
def test_wrong_stage_order_or_count_is_skipped(tmp_path, stages):
    good = _scenario("good")
    bad = {**_scenario("bad"), "stages": list(stages)}

    scenarios, notices = load_learning(_write_learning(tmp_path, [good, bad]))

    assert [item.id for item in scenarios] == ["good"]
    assert len(notices) == 1


def test_missing_or_malformed_learning_file_shows_no_scenarios(tmp_path):
    missing_scenarios, missing_notices = load_learning(tmp_path / "missing.yaml")

    broken = tmp_path / "broken.yaml"
    broken.write_text("scenarios: [", encoding="utf-8")
    broken_scenarios, broken_notices = load_learning(broken)

    assert missing_scenarios == broken_scenarios == ()
    assert "시나리오 없음" in missing_notices
    assert "시나리오 없음" in broken_notices

@pytest.mark.skipif(not SAMPLES.is_dir(), reason="public samples are unavailable")
def test_learning_numbers_match_public_samples():
    openssh = (SAMPLES / "OpenSSH_2k.log").read_text(
        encoding="utf-8", errors="replace"
    )
    failed_for_ip = [
        line
        for line in openssh.splitlines()
        if "Failed password for" in line and "183.62.140.253" in line
    ]
    apache = (SAMPLES / "apache_logs").read_text(encoding="utf-8", errors="replace")
    not_found = [
        line
        for line in apache.splitlines()
        if len(parts := line.split()) > 8 and parts[8] == "404"
    ]
    text = LEARNING_YAML.read_text(encoding="utf-8")

    assert len(failed_for_ip) == 286
    assert len(not_found) == 213
    assert "286" in text
    assert "213" in text
