import { describe, expect, it } from "vitest";
import type { AlertItem, RecordItem, UnifiedEvent } from "../types/api";
import {
  buildRelationGraph,
  buildSequence,
  buildWaveBuckets,
  classifyEvent,
  eventInRelationEdge,
  eventInRelationNode,
  pickSequencePair,
} from "../utils/visualGraphs";

function rec(overrides: Partial<RecordItem> & Pick<RecordItem, "record_id" | "source" | "line_number" | "kind">): RecordItem {
  return { fields: {}, raw: overrides.record_id, ...overrides };
}

function ev(record: RecordItem, timestampMs: number | null, when: string | null = null): UnifiedEvent {
  return { record, timestampMs, when, isEvidence: false };
}

const sshdFail: AlertItem = {
  alert_id: "R-001:1",
  rule_id: "R-001",
  track_value: "203.0.113.50",
  level: "높음",
  category: "bruteforce",
  msg: "ssh 실패",
  evidence: [10, 11],
  confidence: "높음",
  confidence_reason: "",
  why: "",
  next_steps: "",
  wireshark_filter: "",
  caution: "",
  suricata_example: "",
  verdict: "후속 성공 없음",
  verdict_evidence: [],
  verdict_reason: "",
};

const sshdSuccessAlert: AlertItem = {
  ...sshdFail,
  alert_id: "R-001:2",
  msg: "ssh 성공",
  evidence: [10, 11, 12],
  verdict: "침해 의심 (성공 확인)",
  verdict_evidence: [12],
  verdict_reason: "실패 뒤 성공",
};

describe("classifyEvent", () => {
  it("marks sshd success and verdict-success evidence as suspect", () => {
    const successLog = ev(rec({ record_id: "log:12", source: "log", line_number: 12, kind: "sshd 성공", fields: { srcip: "203.0.113.50" } }), 1000);
    expect(classifyEvent(successLog, [])).toBe("suspect");

    const failLog = ev(rec({ record_id: "log:11", source: "log", line_number: 11, kind: "sshd 실패", fields: { srcip: "203.0.113.50" } }), 900);
    // evidence of a confirmed-success alert is treated as suspect context
    expect(classifyEvent(failLog, [sshdSuccessAlert])).toBe("suspect");

    const confirmedByVerdict = ev(rec({ record_id: "log:12", source: "log", line_number: 12, kind: "sshd 기타", fields: { srcip: "203.0.113.50" } }), 1000);
    expect(classifyEvent(confirmedByVerdict, [sshdSuccessAlert])).toBe("suspect");
  });

  it("marks fail/scan signals as fail and others as normal", () => {
    const failLog = ev(rec({ record_id: "log:10", source: "log", line_number: 10, kind: "sshd 실패", fields: { srcip: "203.0.113.50" } }), 1000);
    const web5xx = ev(rec({ record_id: "log:20", source: "log", line_number: 20, kind: "access", fields: { srcip: "1.1.1.1", status: "500" } }), 1000);
    const rst = ev(rec({ record_id: "pkt:30", source: "packet", line_number: 30, kind: "TCP", fields: { src: "1.1.1.1", dst: "2.2.2.2", dport: "80", flags: "RA" } }), 1000);
    const alertEvidence = ev(rec({ record_id: "log:11", source: "log", line_number: 11, kind: "sshd 기타", fields: { srcip: "203.0.113.50" } }), 1000);
    const normal = ev(rec({ record_id: "pkt:40", source: "packet", line_number: 40, kind: "TCP", fields: { src: "1.1.1.1", dst: "2.2.2.2", dport: "80", flags: "SA" } }), 1000);

    expect(classifyEvent(failLog, [])).toBe("fail");
    expect(classifyEvent(web5xx, [])).toBe("fail");
    expect(classifyEvent(rst, [])).toBe("fail");
    expect(classifyEvent(alertEvidence, [sshdFail])).toBe("fail");
    expect(classifyEvent(normal, [])).toBe("normal");
  });

  it("matches alert evidence by source type (packet alert vs log line numbers)", () => {
    const packetAlert: AlertItem = { ...sshdFail, alert_id: "R-002:1", rule_id: "R-002", evidence: [1], verdict: "추가 확인 필요", verdict_evidence: [] };
    const packet = ev(rec({ record_id: "pkt:1", source: "packet", line_number: 1, kind: "TCP", fields: { src: "1.1.1.1", dst: "2.2.2.2", dport: "22", flags: "S" } }), 1000);
    const logSameNumber = ev(rec({ record_id: "log:1", source: "log", line_number: 1, kind: "sshd 기타", fields: { srcip: "1.1.1.1" } }), 1000);

    expect(classifyEvent(packet, [packetAlert])).toBe("fail");
    expect(classifyEvent(logSameNumber, [packetAlert])).toBe("normal");
  });
});

describe("buildWaveBuckets", () => {
  it("counts severities per time bucket and keeps totals", () => {
    const events: UnifiedEvent[] = [
      ev(rec({ record_id: "log:1", source: "log", line_number: 1, kind: "sshd 실패", fields: { srcip: "1.1.1.1" } }), 0),
      ev(rec({ record_id: "log:2", source: "log", line_number: 2, kind: "sshd 성공", fields: { srcip: "1.1.1.1" } }), 10),
      ev(rec({ record_id: "pkt:3", source: "packet", line_number: 3, kind: "TCP", fields: { src: "1.1.1.1", dst: "2.2.2.2", dport: "80", flags: "SA" } }), 90),
      ev(rec({ record_id: "pkt:4", source: "packet", line_number: 4, kind: "TCP", fields: { src: "1.1.1.1", dst: "2.2.2.2", dport: "80", flags: "A" } }), 100),
    ];

    const buckets = buildWaveBuckets(events, [], 2);
    expect(buckets).toHaveLength(2);
    expect(buckets[0]).toMatchObject({ normal: 0, fail: 1, suspect: 1, total: 2 });
    expect(buckets[1]).toMatchObject({ normal: 2, fail: 0, suspect: 0, total: 2 });
    expect(buckets[0].total + buckets[1].total).toBe(events.length);
  });

  it("returns one bucket for a single timestamp and empty for no timed events", () => {
    const one = [ev(rec({ record_id: "log:1", source: "log", line_number: 1, kind: "sshd 실패", fields: {} }), 1000)];
    const single = buildWaveBuckets(one, [], 20);
    expect(single).toHaveLength(1);
    expect(single[0]).toMatchObject({ fail: 1, total: 1, startMs: 1000, endMs: 1000 });

    expect(buildWaveBuckets([ev(rec({ record_id: "log:2", source: "log", line_number: 2, kind: "x", fields: {} }), null)], [], 20)).toEqual([]);
  });
});

describe("buildRelationGraph", () => {
  it("builds top nodes/edges with severity and ports", () => {
    const events: UnifiedEvent[] = [
      ev(rec({ record_id: "p:1", source: "packet", line_number: 1, kind: "TCP", fields: { src: "10.0.0.1", sport: "50000", dst: "2.2.2.2", dport: "22", flags: "S" } }), 1),
      ev(rec({ record_id: "p:2", source: "packet", line_number: 2, kind: "TCP", fields: { src: "10.0.0.1", sport: "50001", dst: "2.2.2.2", dport: "22", flags: "R" } }), 2),
      ev(rec({ record_id: "p:3", source: "packet", line_number: 3, kind: "TCP", fields: { src: "10.0.0.1", sport: "50002", dst: "2.2.2.2", dport: "80", flags: "S" } }), 3),
      ev(rec({ record_id: "p:4", source: "packet", line_number: 4, kind: "TCP", fields: { src: "10.0.0.9", sport: "50003", dst: "9.9.9.9", dport: "53", flags: "S" } }), 4),
    ];

    const graph = buildRelationGraph(events, [], 1, 1);
    expect(graph.nodes.map((n) => n.id)).toEqual(["src:10.0.0.1", "dst:2.2.2.2:22"]);
    expect(graph.edges).toHaveLength(1);
    expect(graph.edges[0]).toMatchObject({ srcIp: "10.0.0.1", dstLabel: "2.2.2.2:22", count: 2, severity: "fail" });
    expect(graph.edges[0].ports).toEqual(["22"]);

    const full = buildRelationGraph(events, [], 6, 6);
    const edge = full.edges.find((e) => e.key === "10.0.0.1=>2.2.2.2:22");
    expect(edge?.ports).toEqual(["22"]);

    // node/edge helpers
    expect(eventInRelationNode(events[0], { id: "src:10.0.0.1", role: "src", count: 3, suspect: false })).toBe(true);
    expect(eventInRelationNode(events[0], { id: "dst:2.2.2.2:22", role: "dst", count: 2, suspect: false })).toBe(true);
    expect(eventInRelationEdge(events[0], { key: "10.0.0.1=>2.2.2.2:22", srcIp: "10.0.0.1", dstLabel: "2.2.2.2:22", dstIp: "2.2.2.2", count: 2, severity: "fail", ports: ["22"] })).toBe(true);
  });
});

describe("pickSequencePair and buildSequence", () => {
  const events: UnifiedEvent[] = [
    ev(rec({ record_id: "p:1", source: "packet", line_number: 1, kind: "TCP", fields: { src: "1.1.1.1", sport: "50000", dst: "2.2.2.2", dport: "22", flags: "S" } }), 100),
    ev(rec({ record_id: "p:2", source: "packet", line_number: 2, kind: "TCP", fields: { src: "2.2.2.2", sport: "22", dst: "1.1.1.1", dport: "50000", flags: "SA" } }), 200),
    ev(rec({ record_id: "p:3", source: "packet", line_number: 3, kind: "TCP", fields: { src: "1.1.1.1", sport: "50000", dst: "2.2.2.2", dport: "22", flags: "A" } }), 300),
    ev(rec({ record_id: "p:4", source: "packet", line_number: 4, kind: "TCP", fields: { src: "2.2.2.2", sport: "22", dst: "1.1.1.1", dport: "50000", flags: "R" } }), 400),
    ev(rec({ record_id: "log:5", source: "log", line_number: 5, kind: "sshd 실패", fields: { srcip: "1.1.1.1", user: "root" } }), 500),
  ];

  it("picks selected record pair, then alert pair, then most common pair", () => {
    const selectedRecord = events[0].record;
    expect(pickSequencePair(events, [], null, selectedRecord)).toEqual({ clientIp: "1.1.1.1", serverIp: "2.2.2.2" });

    const alert: AlertItem = { ...sshdFail, track_value: "1.1.1.1" };
    expect(pickSequencePair(events, [], alert, null)).toEqual({ clientIp: "1.1.1.1", serverIp: "2.2.2.2" });

    expect(pickSequencePair(events, [], null, null)).toEqual({ clientIp: "1.1.1.1", serverIp: "2.2.2.2" });
  });

  it("builds ordered sequence with directions, labels and limit", () => {
    const pair = { clientIp: "1.1.1.1", serverIp: "2.2.2.2" };
    const seq = buildSequence(events, [], pair, 30);
    expect(seq.map((s) => s.direction)).toEqual(["toServer", "toClient", "toServer", "toClient", "toServer"]);
    expect(seq.map((s) => s.label)).toEqual(["TCP SYN", "TCP SYN-ACK", "TCP ACK", "TCP RST", "sshd 실패 (root)"]);
    expect(seq[3].severity).toBe("fail");
    expect(seq[4].severity).toBe("fail");

    const limited = buildSequence(events, [], pair, 2);
    expect(limited).toHaveLength(2);
    expect(limited[1].label).toBe("TCP SYN-ACK");
  });
});
