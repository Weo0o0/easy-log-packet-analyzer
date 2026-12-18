"""순수 함수 기반 용어 툴팁 헬퍼 (Step 8.8).

help.yaml 의 "상태/열/용어"를 합쳐 툴팁 HTML을 만든다.
Streamlit 의존 없음. 모든 출력은 HTML 이스케이프한다.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from elpa.layer_help import _esc
from elpa.limits import open_checked, read_bounded

_HELP_PATH = Path(__file__).resolve().parents[1] / "help.yaml"

_CSS = """<style>
.elpa-term{
  position:relative;
  display:inline-block;
  border-bottom:1px dashed #38BDF8;
  cursor:help;
  color:inherit;
  text-decoration:none;
}
.elpa-term:focus{outline:1px solid #38BDF8;outline-offset:2px;border-radius:2px}
.elpa-term>.elpa-tip{
  display:none;
  position:absolute;
  left:0;
  top:calc(100% + 6px);
  z-index:30;
  min-width:220px;
  max-width:320px;
  padding:10px 12px;
  border-radius:10px;
  background:#0E1117;
  color:#FAFAFA;
  border:1px solid #2d3a4f;
  box-shadow:0 8px 24px rgba(0,0,0,.35);
  font-size:13px;
  line-height:1.5;
  white-space:normal;
}
.elpa-term:hover>.elpa-tip,.elpa-term:focus>.elpa-tip,.elpa-term:focus-within>.elpa-tip{display:block}
.elpa-tip-cat{display:block;color:#38BDF8;font-size:11px;font-weight:700;margin-bottom:4px}
.elpa-tip-term{display:block;font-weight:700;margin-bottom:4px}
.elpa-tip-meaning{display:block;margin-bottom:4px}
.elpa-tip-analogy{display:block;color:#c9d5e3;font-size:12px}
</style>"""


def _normalize_entry(value: object) -> dict[str, str] | None:
    if isinstance(value, str):
        text = value.strip()
        return {"뜻": text, "분류": "", "비유": ""} if text else None
    if not isinstance(value, dict):
        return None
    meaning = value.get("뜻")
    if not isinstance(meaning, str) or not meaning.strip():
        return None
    category = value.get("분류")
    analogy = value.get("비유")
    return {
        "뜻": meaning.strip(),
        "분류": category.strip() if isinstance(category, str) else "",
        "비유": analogy.strip() if isinstance(analogy, str) else "",
    }


def load_glossary(path: str | Path | None = None) -> dict[str, dict[str, str]]:
    """help.yaml을 읽어 용어 사전을 돌려준다. 실패 시 빈 dict."""
    target = _HELP_PATH if path is None else Path(path)
    try:
        with open_checked(str(target)) as f:
            raw = read_bounded(f).decode("utf-8")
        data = yaml.safe_load(raw)
    except (OSError, ValueError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    if not isinstance(data, dict):
        return {}

    glossary: dict[str, dict[str, str]] = {}
    for group in ("용어", "상태", "열"):
        items = data.get(group)
        if not isinstance(items, dict):
            continue
        for key, value in items.items():
            if not isinstance(key, str) or not key.strip():
                continue
            entry = _normalize_entry(value)
            if entry is None:
                continue
            glossary.setdefault(key.strip(), entry)
    return glossary


def tooltip_css() -> str:
    """툴팁용 <style> 블록을 돌려준다."""
    return _CSS


def render_term(
    term: str,
    glossary: dict[str, dict[str, str]] | None = None,
    text: str | None = None,
) -> str:
    """용어를 툴팁 span으로 렌더링한다. 사전에 없으면 이스케이프한 텍스트만."""
    label = term if text is None else text
    data = _HELP_PATH if glossary is None else None
    if glossary is None:
        glossary = load_glossary(data)
    entry = glossary.get(term)
    if entry is None:
        return _esc(label)

    parts = [f'<span class="elpa-tip-term">{_esc(label)}</span>']
    category = entry.get("분류", "")
    meaning = entry.get("뜻", "")
    analogy = entry.get("비유", "")
    if category:
        parts.insert(0, f'<span class="elpa-tip-cat">{_esc(category)}</span>')
    if meaning:
        parts.append(f'<span class="elpa-tip-meaning">{_esc(meaning)}</span>')
    if analogy:
        parts.append(f'<span class="elpa-tip-analogy">비유: {_esc(analogy)}</span>')
    tip = "".join(parts)
    return (
        f'<span class="elpa-term" tabindex="0">{_esc(label)}'
        f'<span class="elpa-tip" role="tooltip">{tip}</span></span>'
    )


def annotate_terms(
    text: str,
    glossary: dict[str, dict[str, str]] | None = None,
    limit: int | None = None,
) -> str:
    """일반 텍스트에서 사전 용어를 찾아 첫 등장만 툴팁으로 감싼다."""
    if not text:
        return ""
    if glossary is None:
        glossary = load_glossary()
    if not glossary:
        return _esc(text)

    terms = sorted((t for t in glossary if t), key=len, reverse=True)
    if not terms:
        return _esc(text)

    # 긴 용어 우선, 겹침 없이, 용어당 1회만. 원문 위치 기준으로 찾은 뒤
    # 구간을 이스케이프해 조립한다(이미 만든 span 안쪽을 다시 바꾸지 않음).
    used: set[str] = set()
    claimed: list[tuple[int, int, str, str]] = []
    lower = text.lower()
    for term in terms:
        if limit is not None and len(claimed) >= limit:
            break
        key = term.lower()
        if key in used:
            continue
        start = 0
        while True:
            idx = lower.find(key, start)
            if idx == -1:
                break
            end = idx + len(term)
            if any(not (end <= s or idx >= e) for s, e, _, _ in claimed):
                start = idx + 1
                continue
            claimed.append((idx, end, text[idx:end], term))
            used.add(key)
            break

    if not claimed:
        return _esc(text)

    claimed.sort()
    out: list[str] = []
    pos = 0
    for start, end, matched, term in claimed:
        out.append(_esc(text[pos:start]))
        out.append(render_term(term, glossary=glossary, text=matched))
        pos = end
    out.append(_esc(text[pos:]))
    return "".join(out)
