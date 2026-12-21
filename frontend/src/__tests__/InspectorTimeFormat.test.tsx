import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { Inspector } from "../components/Inspector";
import type { DissectResponse, GlossaryMap, RecordItem, UnifiedEvent } from "../types/api";

const glossary: GlossaryMap = {
  "출발 포트": { 뜻: "통신을 시작한 쪽이 사용한 포트 번호입니다.", 분류: "네트워크", 비유: "보낸 사람 쪽 내선 번호" },
  "목적 포트": { 뜻: "통신을 받는 쪽 서비스의 포트 번호입니다.", 분류: "네트워크", 비유: "받는 사람 쪽 내선 번호" },
  "플래그": { 뜻: "TCP 연결 상태를 나타내는 표시입니다.", 분류: "네트워크", 비유: "깃발 신호" },
};

const dissect: DissectResponse = {
  record: { line_number: 1, kind: "TCP", fields: {}, raw: "raw" },
  pieces: [],
};

const packet: RecordItem = {
  record_id: "packet:1",
  source: "packet",
  line_number: 1,
  kind: "TCP",
  fields: { src: "1.1.1.1", sport: "12345", dst: "2.2.2.2", dport: "22", flags: "SYN" },
  raw: "TCP 1.1.1.1:12345 -> 2.2.2.2:22 [SYN]",
};

describe("Inspector time/context", () => {
  it("formats epoch packet time in selected zone and shows raw epoch", () => {
    const selectedEvent: UnifiedEvent = { record: packet, when: "1795440420.361534", timestampMs: 1795440420361.534, isEvidence: false };
    render(
      <Inspector
        selectedRecord={packet}
        selectedEvent={selectedEvent}
        dissect={dissect}
        loading={false}
        error={null}
        glossary={glossary}
        timeZone="Asia/Seoul"
      />,
    );

    expect(screen.getAllByText(/2026-11-23 22:27:00\.361/).length).toBeGreaterThan(0);
    expect(screen.getByText("epoch 1795440420.361534")).toBeInTheDocument();
    expect(screen.getByText("이 줄 맥락")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "출발 포트 용어 설명" }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("button", { name: "목적 포트 용어 설명" }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("button", { name: "플래그 용어 설명" }).length).toBeGreaterThan(0);
  });
});
