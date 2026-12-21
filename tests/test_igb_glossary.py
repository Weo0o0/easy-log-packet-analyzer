from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import app
from elpa.tooltip import load_glossary


client = TestClient(app)

REQUIRED = [
    "출발 포트",
    "목적 포트",
    "플래그",
    "SYN",
    "ACK",
    "RST",
    "FIN",
    "PSH",
    "SYN-ACK",
    "ARP",
    "ICMP",
    "22 포트 (SSH)",
    "53 포트 (DNS)",
    "80 포트 (HTTP)",
    "443 포트 (HTTPS)",
    "3389 포트 (RDP)",
]


def test_glossary_contains_required_terms_for_inspector_and_drawer():
    glossary = load_glossary()
    for term in REQUIRED:
        entry = glossary.get(term)
        assert isinstance(entry, dict), term
        assert entry.get("뜻", "").strip(), term
        assert entry.get("분류", "").strip(), term
        assert entry.get("비유", "").strip(), term

    # 인스펙터 라벨/기존 키도 유지
    for term in ("포트", "TCP", "UDP", "DNS", "HTTP", "IP 주소", "출발지", "목적지"):
        assert term in glossary


def test_api_glossary_exposes_required_terms():
    data = client.get("/api/glossary").json()
    for term in ("출발 포트", "목적 포트", "플래그", "SYN-ACK", "ARP", "ICMP", "443 포트 (HTTPS)"):
        assert term in data
        assert data[term]["뜻"]
