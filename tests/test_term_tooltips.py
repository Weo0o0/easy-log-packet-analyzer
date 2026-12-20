"""용어 툴팁 동작 검증 (사전·렌더링·이스케이프)."""

from __future__ import annotations

import re
from html import escape as html_escape
from pathlib import Path

import pytest
import yaml

from elpa.tooltip import annotate_terms, load_glossary, render_term, tooltip_css

ROOT = Path(__file__).resolve().parents[1]
HELP = ROOT / "help.yaml"
PAYLOADS = (
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "a\"'b",
)


def _glossary(term: str, meaning: str = "뜻", category: str = "분류", analogy: str = "비유"):
    return {term: {"뜻": meaning, "분류": category, "비유": analogy}}


def test_help_yaml_has_legacy_groups_and_new_term_group():
    data = yaml.safe_load(HELP.read_text(encoding="utf-8"))

    for group in ("상태", "열"):
        assert isinstance(data[group], dict) and data[group]
        assert all(isinstance(value, str) for value in data[group].values())
    terms = data["용어"]
    assert isinstance(terms, dict) and terms
    for entry in terms.values():
        assert isinstance(entry, dict)
        assert all(
            isinstance(entry[key], str) and entry[key].strip()
            for key in ("뜻", "분류", "비유")
        )


def test_load_glossary_merges_term_status_and_column_groups():
    glossary = load_glossary(HELP)

    assert set(_glossary("패킷")["패킷"]) <= set(glossary["패킷"])
    assert isinstance(glossary["S0"]["뜻"], str) and glossary["S0"]["뜻"]
    assert isinstance(glossary["번호"]["뜻"], str) and glossary["번호"]["뜻"]
    assert load_glossary(ROOT / "없는-help.yaml") == {}


def test_tooltip_css_has_focus_and_hover_term_styles():
    css = tooltip_css()

    assert "<style>" in css and "</style>" in css
    assert ".elpa-term" in css
    assert "dashed" in css
    assert re.search(r"cursor\s*:\s*help", css)
    assert ".elpa-term:hover" in css
    assert ".elpa-term:focus" in css


def test_render_term_wraps_known_term_with_tooltip():
    html = render_term("패킷", _glossary("패킷", "작은 조각", "네트워크", "작은 봉투"))

    assert 'class="elpa-term"' in html
    assert 'tabindex="0"' in html
    assert 'role="tooltip"' in html
    for text in ("작은 조각", "네트워크", "작은 봉투"):
        assert text in html


def test_render_term_unknown_returns_escaped_label_only():
    assert render_term("없는 용어", {}) == "없는 용어"
    assert render_term("x", {}, text="<b>x</b>") == "&lt;b&gt;x&lt;/b&gt;"


@pytest.mark.parametrize("payload", PAYLOADS)
def test_render_term_escapes_unknown_label(payload):
    assert render_term("없는 용어", {}, text=payload) == html_escape(payload, quote=True)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_render_term_escapes_glossary_values_from_yaml(payload, tmp_path):
    path = tmp_path / "glossary.yaml"
    path.write_text(
        yaml.safe_dump(
            {"용어": {payload: {"뜻": payload, "분류": payload, "비유": payload}}},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    html = render_term(payload, load_glossary(path), text=payload)

    assert "<script" not in html and "<img" not in html
    assert html_escape(payload, quote=True) in html


@pytest.mark.parametrize("payload", PAYLOADS)
def test_annotate_terms_escapes_input_and_glossary(payload):
    html = annotate_terms(
        f"패킷 {payload}",
        {"패킷": {"뜻": payload, "분류": "", "비유": ""}},
    )

    assert "<script" not in html and "<img" not in html
    assert html_escape(payload, quote=True) in html


def test_annotate_terms_wraps_same_term_only_once():
    html = annotate_terms("패킷을 보고 다시 패킷을 본다", _glossary("패킷"))

    assert html.count('class="elpa-term"') == 1
    assert html.count('role="tooltip"') == 1
    assert html.endswith("패킷을 본다")

