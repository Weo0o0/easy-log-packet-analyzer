from __future__ import annotations

from datetime import datetime, timezone

from elpa.notes import StudyNote, render_note
from elpa.rules import Alert


def test_render_note_escapes_untrusted_markdown_and_html():
    raw_line = "distinctive raw log line that must stay private"
    alert = Alert(
        "test", "", "낮음", "test", "<script>alert(1)</script> [link](x)",
        (7,), "근거 충분", "",
    )
    note = render_note(
        StudyNote(
            ["<script> [file](x).log"], [alert], [], [],
            datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
    )
    assert "&lt;script&gt;" in note
    assert r"\[link\]\(x\)" in note
    assert raw_line not in note
