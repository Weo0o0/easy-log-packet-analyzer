import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { RecordItem, UnifiedEvent } from "../types/api";
import type { SequenceStep } from "../utils/visualGraphs";

vi.mock("../utils/visualGraphs", () => ({
  buildWaveBuckets: vi.fn((...args: unknown[]) => {
    const events = args[0] as UnifiedEvent[];
    return events.map((ev, index) => ({
      index,
      startMs: ev.timestampMs ?? index,
      endMs: ev.timestampMs ?? index,
      normal: 1,
      fail: 0,
      suspect: 0,
      total: 1,
      events: [ev],
    }));
  }),
  buildRelationGraph: vi.fn(() => ({
    nodes: [
      { id: "src:1.1.1.1", role: "src", count: 2, suspect: "normal" },
      { id: "dst:2.2.2.2:80", role: "dst", count: 2, suspect: "normal" },
    ],
    edges: [
      {
        key: "1.1.1.1=>2.2.2.2:80",
        srcIp: "1.1.1.1",
        dstLabel: "2.2.2.2:80",
        dstIp: "2.2.2.2",
        count: 2,
        severity: "normal",
        ports: ["80"],
      },
    ],
  })),
  eventInRelationNode: vi.fn(() => true),
  eventInRelationEdge: vi.fn(() => true),
  pickSequencePair: vi.fn(() => ({ clientIp: "1.1.1.1", serverIp: "2.2.2.2" })),
  buildSequence: vi.fn(() => [
    { recordId: "p:1", timestampMs: 1, when: "00:00:01", direction: "toServer", label: "SYN", severity: "normal", source: "packet" },
    { recordId: "p:2", timestampMs: 2, when: "00:00:02", direction: "toClient", label: "SYN-ACK", severity: "normal", source: "packet" },
  ] as SequenceStep[]),
}));

const graph = vi.mocked(await import("../utils/visualGraphs"));

import { TimelineBar } from "../components/TimelineBar";
import { MainView } from "../components/MainView";

function ev(id: string, t: number): UnifiedEvent {
  const record: RecordItem = {
    record_id: `p:${id}`,
    source: "packet",
    line_number: Number(id),
    kind: "TCP",
    fields: { src: "1.1.1.1", sport: "50000", dst: "2.2.2.2", dport: "80" },
    raw: `raw-${id}`,
  };
  return {
    record,
    when: "2026-03-10T13:26:16Z",
    timestampMs: t,
    isEvidence: false,
  };
}

const events = [ev("1", Date.parse("2026-03-10T13:26:16Z")), ev("2", Date.parse("2026-03-10T13:26:17Z"))];

function renderMainView() {
  return render(
    <MainView
      events={events}
      conversations={[]}
      segment="all"
      onSegmentChange={() => {}}
      searchQuery=""
      onSearchChange={() => {}}
      activeChips={[]}
      onRemoveChip={() => {}}
      selectedRecordId={null}
      onSelectRecord={() => {}}
      selectedAlert={null}
      timeZone="Asia/Seoul"
    />,
  );
}

beforeEach(() => {
  vi.mocked(graph.buildWaveBuckets).mockClear();
  vi.mocked(graph.buildRelationGraph).mockClear();
  vi.mocked(graph.eventInRelationNode).mockClear();
  vi.mocked(graph.eventInRelationEdge).mockClear();
  vi.mocked(graph.pickSequencePair).mockClear();
  vi.mocked(graph.buildSequence).mockClear();
});

describe("visual graph UI", () => {
  it("keeps visual panel collapsed by default and opens relation tab first", async () => {
    const user = userEvent.setup();
    renderMainView();
    expect(screen.queryByRole("tab", { name: "통신 관계도" })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "시각화 펼치기" }));
    expect(screen.getByRole("tab", { name: "통신 관계도" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("출발지 IP")).toBeInTheDocument();
    expect(screen.getByText("대상")).toBeInTheDocument();
  });

  it("switches all three tabs", async () => {
    const user = userEvent.setup();
    renderMainView();
    await user.click(screen.getByRole("button", { name: "시각화 펼치기" }));

    await user.click(screen.getByRole("tab", { name: "히트맵" }));
    expect(screen.getByText("출발지/대상 히트맵")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "대화 흐름도" }));
    expect(screen.getByText("SYN")).toBeInTheDocument();
    expect(screen.getByText("SYN-ACK")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "통신 관계도" }));
    expect(screen.getByText("실패/스캔")).toBeInTheDocument();
  });

  it("selects a waveform bucket and clears its filter", async () => {
    const user = userEvent.setup();
    const onSelectBucket = vi.fn();
    const { rerender } = render(
      <TimelineBar
        events={events}
        selectedBucketIndex={null}
        onSelectBucket={onSelectBucket}
        timeZone="Asia/Seoul"
        alerts={[]}
      />,
    );
    await user.click(screen.getByRole("button", { name: /구간 1/ }));
    expect(onSelectBucket).toHaveBeenCalledWith(0);

    rerender(
      <TimelineBar
        events={events}
        selectedBucketIndex={0}
        onSelectBucket={onSelectBucket}
        timeZone="Asia/Seoul"
        alerts={[]}
      />,
    );
    await user.click(screen.getByRole("button", { name: /시간대 필터 해제/ }));
    expect(onSelectBucket).toHaveBeenLastCalledWith(null);
  });

  it("filters events from a relation node click and clears it", async () => {
    const user = userEvent.setup();
    renderMainView();
    await user.click(screen.getByRole("button", { name: "시각화 펼치기" }));

    await user.click(screen.getByText("1.1.1.1", { selector: "text" }));
    expect(screen.getByRole("button", { name: "관계도 필터 해제" })).toBeInTheDocument();
    expect(graph.eventInRelationNode).toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "관계도 필터 해제" }));
    expect(screen.queryByRole("button", { name: "관계도 필터 해제" })).not.toBeInTheDocument();
  });
});
