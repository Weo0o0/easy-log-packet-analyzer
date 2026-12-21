import { describe, it, expect } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { Inspector } from "../components/Inspector";
import type {
  AlertItem,
  DissectResponse,
  GlossaryMap,
  RecordItem,
  UnifiedEvent,
} from "../types/api";

const glossary: GlossaryMap = {
  "출발 포트": { 뜻: "통신을 시작한 쪽이 사용한 포트 번호입니다.", 분류: "네트워크", 비유: "보낸 사람 쪽 내선 번호" },
};

const alert: AlertItem = {
  alert_id: "R-001:1",
  rule_id: "R-001",
  track_value: "1.1.1.1",
  level: "높음",
  category: "인증 시도",
  msg: "반복된 로그인 실패 탐지",
  evidence: [1],
  confidence: "높음",
  confidence_reason: "단시간 반복",
  why: "무차별 대입 의심",
  next_steps: "성공 여부 확인",
  wireshark_filter: "ip.src == 1.1.1.1",
  caution: "",
  suricata_example: "",
  verdict: "후속 성공 없음",
  verdict_evidence: [],
  verdict_reason: "성공 기록이 없습니다.",
};

const packet: RecordItem = {
  record_id: "packet:1",
  source: "packet",
  line_number: 1,
  kind: "TCP",
  fields: { src: "1.1.1.1", sport: "12345", dst: "2.2.2.2", dport: "22", flags: "SYN" },
  raw: "TCP 1.1.1.1:12345 -> 2.2.2.2:22 [SYN]",
};

const selectedEvent: UnifiedEvent = {
  record: packet,
  when: "1795440420.361534",
  timestampMs: 1795440420361.534,
  isEvidence: false,
};

function dissectWith(...texts: string[]): DissectResponse {
  return {
    record: { line_number: 1, kind: "TCP", fields: {}, raw: "raw" },
    pieces: texts.map((text, index) => ({
      number: index + 1,
      label: "시각",
      text,
      explanation: "언제 일어난 일인지 나타내는 시간이에요.",
    })),
  };
}

describe("Inspector time/context", () => {
  it("formats the epoch time piece in the selected zone and explains the alert", () => {
    render(
      <Inspector
        selectedRecord={packet}
        selectedEvent={selectedEvent}
        selectedAlert={alert}
        dissect={dissectWith("1795440420.361534")}
        loading={false}
        error={null}
        glossary={glossary}
        timeZone="Asia/Seoul"
      />,
    );

    expect(screen.getByText("2026-11-23 22:27:00.361 KST")).toBeInTheDocument();
    expect(screen.getByText("epoch 1795440420.361534")).toBeInTheDocument();
    expect(screen.getByText("이 줄 맥락")).toBeInTheDocument();
    expect(
      within(screen.getByRole("region", { name: "맥락 설명" })).getByText(
        /무차별 대입 의심/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText(/의심 기록으로 남습니다/)).toBeInTheDocument();
    expect(screen.queryByText("출발 포트")).not.toBeInTheDocument();
  });

  it("keeps log time text intact and labels UTC", () => {
    render(
      <Inspector
        selectedRecord={packet}
        selectedEvent={selectedEvent}
        dissect={dissectWith("Dec 10 06:55:48", "1700000000")}
        loading={false}
        error={null}
        glossary={glossary}
        timeZone="UTC"
      />,
    );

    expect(screen.getByText("Dec 10 06:55:48")).toBeInTheDocument();
    expect(screen.getByText("2023-11-14 22:13:20 UTC")).toBeInTheDocument();
    expect(screen.getByText("epoch 1700000000")).toBeInTheDocument();
  });
});
