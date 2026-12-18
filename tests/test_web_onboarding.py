from __future__ import annotations

from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from streamlit.testing.v1 import AppTest

from app import _infer_sshd_year

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app.py"
SEOUL = ZoneInfo("Asia/Seoul")


class FakeUpload:
    def __init__(self, name: str, content: bytes) -> None:
        self.name = name
        self._content = content

    def getvalue(self) -> bytes:
        return self._content


def test_config_has_no_address_and_keeps_public_settings():
    config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")

    assert "address" not in config
    assert "maxUploadSize = 10" in config
    assert "gatherUsageStats = false" in config


def test_python_version_is_311():
    assert (ROOT / ".python-version").read_text(encoding="utf-8").strip() == "3.11"


def test_readme_has_usage_and_sensitive_warning():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "3단계 사용법" in readme
    assert "민감정보 안내" in readme
    assert "개인정보" in readme
    assert "회사 실무 로그" in readme
    assert "올리지 마세요" in readme


def test_infer_sshd_year_from_content_and_fallback():
    assert _infer_sshd_year(FakeUpload("auth.log", b"2024-03-10 10:00:00 Failed password")) == 2024
    assert _infer_sshd_year(FakeUpload("auth.log", b"Mar 10 10:00:00 host sshd[1]: Failed password")) == datetime.now(SEOUL).year


def test_initial_state_has_demo_button_banner_and_korean_sidebar():
    app = AppTest.from_file(str(APP)).run(timeout=20)

    assert not app.exception
    assert [b.label for b in app.button] and any("1클릭 체험" in b.label for b in app.button)
    assert any("업로드 파일은 분석 직후 임시 삭제돼요" in w.value for w in app.warning)
    assert any("회사 실무 로그나 개인정보가 담긴 파일은 올리지 마세요" in w.value for w in app.warning)

    labels = [w.label for w in [*app.text_input, *app.number_input]]
    assert "로그에 적힌 시간대" in labels
    assert "auth.log 연도" in labels
    assert "같은 사건으로 묶을 시간 범위(초)" in labels
    joined = " ".join(labels)
    assert "log_tz" not in joined
    assert "window_seconds" not in joined

    year_input = next(w for w in app.number_input if w.label == "auth.log 연도")
    assert year_input.value == datetime.now(SEOUL).year


def test_demo_flow_sets_state_and_shows_analysis_then_closes():
    app = AppTest.from_file(str(APP)).run(timeout=20)
    app.button(key="demo_start_button").click().run(timeout=30)

    assert not app.exception
    assert app.session_state["demo_scenario"] == "ssh_dns"
    tab_labels = [tab.label for tab in app.tabs]
    assert tab_labels[:2] == ["시나리오 학습", "분석"]
    assert "로그 탭" in tab_labels and "패킷 탭" in tab_labels and "대화 요약 탭" in tab_labels
    metrics = {m.label: m.value for m in app.metric}
    assert int(metrics["로그"]) > 0
    assert int(metrics["패킷"]) > 0
    assert any("예시 체험 중" in item.value for item in app.markdown)

    app.button(key="demo_close_button").click().run(timeout=20)

    assert not app.exception
    assert app.session_state["demo_scenario"] is None
    assert any(item.value == "아직 파일이 없습니다" for item in app.info)
