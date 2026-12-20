from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_help_yaml_loads_safely():
    data = yaml.safe_load((ROOT / "help.yaml").read_text(encoding="utf-8"))

    assert isinstance(data, dict)


def test_elpa_exports_step4_helpers():
    import elpa

    assert callable(elpa.read_pcap)
    assert callable(elpa.build_conversations)
