from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_python_version_is_311():
    assert (ROOT / ".python-version").read_text(encoding="utf-8").strip() == "3.11"


def test_readme_has_usage_and_sensitive_warning():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "3단계 사용법" in readme
    assert "민감정보 안내" in readme
    assert "개인정보" in readme
    assert "회사 실무 로그" in readme
    assert "올리지 마세요" in readme
