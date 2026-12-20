import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { EventTable } from "../components/EventTable";
import { TimelineBar } from "../components/TimelineBar";
import { FlowView } from "../components/FlowView";
import { Heatmap, type HeatmapFilter } from "../components/Heatmap";
import { EvidenceGroupList } from "../components/EvidenceGroupList";
import { formatClockInZone, formatWhenInZone } from "../utils/time";
import { trafficView } from "../utils/traffic";
import type { AlertItem, EvidenceStep, RecordItem, UnifiedEvent } from "../types/api";

function ev(overrides: Partial<UnifiedEvent> & { record: RecordItem }): UnifiedEvent {
  return { when: null, timestampMs: null, isEvidence: false, ...overrides };
}

const alert: AlertItem = {
  alert_id: "R-002:1",
  rule_id: "R-002",
  track_value: "203.0.113.50",
  level: "높음",
  category: "정찰",
  msg: "짧은 시간에 여러 포트 접속 (포트 스캔 의심)",
  evidence: [1, 2, 3],
  confidence: "높음",
  confidence_reason: "",
  why: "",
  next_steps: "",
  wireshark_filter: "",
  caution: "",
  suricata_example: "",
  verdict: "추가 확인 필요",
  verdict_evidence: [],
  verdict_reason: "",
};

describe("time zone alignment", () => {
  it("formats same instant in selected zone for table and timeline", () => {
    const ms = Date.parse("2026-03-10T13:26:16Z");
    expect(formatClockInZone(ms, "Asia/Seoul")).toBe("22:26:16");
    expect(formatClockInZone(ms, "UTC")).toBe("13:26:16");
    expect(formatWhenInZone("2026-03-10T13:26:16Z", "Asia/Seoul")).toBe("22:26:16");

    const events: UnifiedEvent[] = [
      ev({
        when: "2026-03-10T13:26:16Z",
        timestampMs: ms,
        record: {
          record_id: "packet:1",
          source: "packet",
          line_number: 1,
          kind: "TCP",
          fields: { src: "1.1.1.1", sport: "1000", dst: "2.2.2.2", dport: "80" },
          raw: "raw-1",
        },
      }),
    ];

    const { rerender } = render(
      <EventTable
        events={events}
        conversations={[]}
        segment="all"
        selectedRecordId={null}
        onSelectRecord={() => {}}
        glossary={{}}
        timeZone="Asia/Seoul"
      />,
    );
    expect(screen.getByText("22:26:16")).toBeInTheDocument();

    rerender(
      <TimelineBar
        events={events}
        selectedBucketIndex={null}
        onSelectBucket={() => {}}
        timeZone="Asia/Seoul"
      />,
    );
    expect(screen.getAllByText(/22:26:16/).length).toBeGreaterThan(0);
  });
});

describe("evidence grouping", () => {
  it("groups by src and dst ip, summarizes ports, expands items with port and time", async () => {
    const user = userEvent.setup();
    const recordsByNumber = new Map<number, RecordItem>([
      [1, { record_id: "p:1", source: "packet", line_number: 1, kind: "TCP", fields: { src: "172.28.0.100", sport: "50000", dst: "172.28.0.10", dport: "22", time: "1710000000" }, raw: "r1" }],
      [2, { record_id: "p:2", source: "packet", line_number: 2, kind: "TCP", fields: { src: "172.28.0.100", sport: "50001", dst: "172.28.0.10", dport: "80", time: "1710000001" }, raw: "r2" }],
      [3, { record_id: "p:3", source: "packet", line_number: 3, kind: "TCP", fields: { src: "172.28.0.100", sport: "50002", dst: "172.28.0.11", dport: "443", time: "1710000002" }, raw: "r3" }],
    ]);
    const steps: EvidenceStep[] = [
      { index: 1, total: 3, when: null, when_text: "시각 정보 없음", number: 1, summary: "s1", explanation: "e1", related_packets: [], chain: [] },
      { index: 2, total: 3, when: null, when_text: "시각 정보 없음", number: 2, summary: "s2", explanation: "e2", related_packets: [], chain: [] },
      { index: 3, total: 3, when: null, when_text: "시각 정보 없음", number: 3, summary: "s3", explanation: "e3", related_packets: [], chain: [] },
    ];
    render(<EvidenceGroupList steps={steps} recordsByNumber={recordsByNumber} currentIndex={0} onSelectIndex={() => {}} timeZone="UTC" />);
    expect(screen.getByText(/2개 묶음/)).toBeInTheDocument();
    expect(screen.getByText(/172.28.0.100 -> 172.28.0.10 포트 2개 \(22~80\)/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /172.28.0.100 -> 172.28.0.10/ }));
    expect(screen.getByText("#1")).toBeInTheDocument();
    expect(screen.getByText("#2")).toBeInTheDocument();
    expect(screen.getByText(":22")).toBeInTheDocument();
    expect(screen.getByText(":80")).toBeInTheDocument();
    expect(screen.queryByText("-")).not.toBeInTheDocument();
  });
});

describe("flow view", () => {
  it("shows normalized src, dst/port, verdict and flips response direction", () => {
    const record: RecordItem = { record_id: "p:1", source: "packet", line_number: 1, kind: "TCP", fields: { src: "172.28.0.10", sport: "22", dst: "172.28.0.100", dport: "50000" }, raw: "r1" };
    render(<FlowView alert={alert} selectedRecord={record} />);
    expect(screen.getByText("172.28.0.100")).toBeInTheDocument();
    expect(screen.getByText("172.28.0.10:22")).toBeInTheDocument();
    expect(screen.getByText("추가 확인 필요")).toBeInTheDocument();
  });
});

describe("heatmap filter", () => {
  it("normalizes response packets and filters by clicked cell", async () => {
    const user = userEvent.setup();
    const events: UnifiedEvent[] = [
      ev({ when: "2026-03-10T13:26:16Z", timestampMs: Date.parse("2026-03-10T13:26:16Z"), record: { record_id: "p:1", source: "packet", line_number: 1, kind: "TCP", fields: { src: "1.1.1.1", sport: "50000", dst: "2.2.2.2", dport: "80" }, raw: "r1" } }),
      ev({ when: "2026-03-10T13:26:17Z", timestampMs: Date.parse("2026-03-10T13:26:17Z"), record: { record_id: "p:2", source: "packet", line_number: 2, kind: "TCP", fields: { src: "2.2.2.2", sport: "80", dst: "1.1.1.1", dport: "50000" }, raw: "r2" } }),
      ev({ when: "2026-03-10T13:26:18Z", timestampMs: Date.parse("2026-03-10T13:26:18Z"), record: { record_id: "p:3", source: "packet", line_number: 3, kind: "TCP", fields: { src: "3.3.3.3", sport: "40000", dst: "4.4.4.4", dport: "53" }, raw: "r3" } }),
    ];

    function Harness() {
      const [filter, setFilter] = useState<HeatmapFilter | null>(null);
      const filtered = filter ? events.filter((e) => {
        const t = trafficView(e.record);
        return t.srcIp === filter.srcIp && t.dstLabel === filter.dstLabel;
      }) : events;
      return (
        <div>
          <Heatmap events={events} timeZone="Asia/Seoul" filter={filter} onFilterChange={setFilter} />
          <div data-testid="count">{filtered.length}</div>
        </div>
      );
    }

    render(<Harness />);
    await user.click(screen.getByRole("button", { name: "히트맵 펼치기" }));
    const cell = screen.getByRole("button", { name: "1.1.1.1에서 2.2.2.2:80로 2건" });
    await user.click(cell);
    expect(screen.getByTestId("count").textContent).toBe("2");
    await user.click(screen.getByRole("button", { name: "초기화" }));
    expect(screen.getByTestId("count").textContent).toBe("3");
  });
});
