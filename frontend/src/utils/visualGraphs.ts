import type { AlertItem, RecordItem, UnifiedEvent } from "../types/api";
import { trafficView } from "./traffic";

export type EventSeverity = "normal" | "fail" | "suspect";

const SEVERITY_RANK: Record<EventSeverity, number> = {
  normal: 0,
  fail: 1,
  suspect: 2,
};

function alertEvidenceSource(alert: AlertItem): "log" | "packet" {
  return alert.rule_id === "R-002" ? "packet" : "log";
}

function alertTouchesRecord(alert: AlertItem, record: RecordItem, numbers: number[]): boolean {
  if (!numbers.includes(record.line_number)) return false;
  return alertEvidenceSource(alert) === record.source;
}

function isSshdSuccess(record: RecordItem): boolean {
  return record.kind === "sshd 성공";
}

function isSshdFail(record: RecordItem): boolean {
  return record.kind === "sshd 실패";
}

function isWebErrorStatus(record: RecordItem): boolean {
  const status = (record.fields.status ?? "").trim();
  if (!/^\d{3}$/.test(status)) return false;
  const code = Number(status);
  return code >= 400 && code <= 599;
}

function hasTcpRst(record: RecordItem): boolean {
  const flags = (record.fields.flags ?? "").toUpperCase();
  return flags.includes("R");
}

export function classifyEvent(ev: UnifiedEvent, alerts: AlertItem[]): EventSeverity {
  const { record } = ev;

  if (isSshdSuccess(record)) return "suspect";
  for (const alert of alerts) {
    if (alert.verdict !== "침해 의심 (성공 확인)") continue;
    if (
      alertTouchesRecord(alert, record, alert.evidence) ||
      alertTouchesRecord(alert, record, alert.verdict_evidence)
    ) {
      return "suspect";
    }
  }

  if (isSshdFail(record) || isWebErrorStatus(record) || hasTcpRst(record)) return "fail";
  for (const alert of alerts) {
    if (alertTouchesRecord(alert, record, alert.evidence)) return "fail";
  }

  return "normal";
}

export interface WaveBucket {
  index: number;
  startMs: number;
  endMs: number;
  normal: number;
  fail: number;
  suspect: number;
  total: number;
  events: UnifiedEvent[];
}

export function buildWaveBuckets(
  events: UnifiedEvent[],
  alerts: AlertItem[],
  bucketCount = 20,
): WaveBucket[] {
  const timed = events.filter(
    (ev): ev is UnifiedEvent & { timestampMs: number } =>
      ev.timestampMs !== null && Number.isFinite(ev.timestampMs),
  );
  if (timed.length === 0) return [];

  let minMs = timed[0].timestampMs;
  let maxMs = timed[0].timestampMs;
  for (const ev of timed) {
    if (ev.timestampMs < minMs) minMs = ev.timestampMs;
    if (ev.timestampMs > maxMs) maxMs = ev.timestampMs;
  }

  const safeCount = Math.max(1, Math.floor(bucketCount));
  if (minMs === maxMs || safeCount === 1) {
    const bucket: WaveBucket = {
      index: 0,
      startMs: minMs,
      endMs: maxMs,
      normal: 0,
      fail: 0,
      suspect: 0,
      total: 0,
      events: [...timed],
    };
    for (const ev of timed) {
      bucket[classifyEvent(ev, alerts)] += 1;
      bucket.total += 1;
    }
    return [bucket];
  }

  const span = maxMs - minMs;
  const buckets: WaveBucket[] = Array.from({ length: safeCount }, (_, index) => ({
    index,
    startMs: Math.round(minMs + (span * index) / safeCount),
    endMs: Math.round(minMs + (span * (index + 1)) / safeCount),
    normal: 0,
    fail: 0,
    suspect: 0,
    total: 0,
    events: [],
  }));

  for (const ev of timed) {
    const rawIdx = Math.floor(((ev.timestampMs - minMs) / span) * safeCount);
    const idx = Math.min(safeCount - 1, Math.max(0, rawIdx));
    const bucket = buckets[idx];
    bucket[classifyEvent(ev, alerts)] += 1;
    bucket.total += 1;
    bucket.events.push(ev);
  }

  return buckets;
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

function isIpLike(value: string): boolean {
  return IPV4.test(value) || (value.includes(":") && /^[0-9a-fA-F:.]+$/.test(value));
}

function rawDstOf(record: RecordItem): string {
  const dst = (record.fields.dst ?? "").trim();
  return endpointIp(dst) || dst;
}

export interface RelationNode {
  id: string;
  role: "src" | "dst";
  count: number;
  suspect: boolean;
}

export interface RelationEdge {
  key: string;
  srcIp: string;
  dstLabel: string;
  dstIp: string;
  count: number;
  severity: EventSeverity;
  ports: string[];
}

export interface RelationGraph {
  nodes: RelationNode[];
  edges: RelationEdge[];
}

function mostCommonPort(events: UnifiedEvent[], a: string, b: string): string | null {
  const counts = new Map<string, number>();
  for (const ev of events) {
    if (ev.record.source !== "packet") continue;
    const t = trafficView(ev.record);
    const pair = (t.srcIp === a && t.dstIp === b) || (t.srcIp === b && t.dstIp === a);
    if (pair && t.dstPort) counts.set(t.dstPort, (counts.get(t.dstPort) ?? 0) + 1);
  }
  let best: string | null = null;
  let bestCount = 0;
  for (const [port, n] of counts) if (n > bestCount) { best = port; bestCount = n; }
  return best;
}

export function buildRelationGraph(
  events: UnifiedEvent[],
  alerts: AlertItem[],
  maxSrc = 6,
  maxDst = 6,
): RelationGraph {
  const srcCount = new Map<string, number>();
  const dstCount = new Map<string, number>();
  const srcSuspect = new Map<string, boolean>();
  const dstSuspect = new Map<string, boolean>();
  const edges = new Map<string, RelationEdge & { portSet: Set<string> }>();

  for (const ev of events) {
    const t = trafficView(ev.record);
    let srcIp = t.srcIp;
    let dstLabel = t.dstLabel;
    let dstIp = t.dstIp || "";
    let port = t.dstPort;
    // 대상 IP가 없는 로그는 같은 출발지 IP가 패킷에서 가장 많이 통신한 서버로 연결한다.
    if (!rawDstOf(ev.record) || !isIpLike(dstIp)) {
      const peer = isIpLike(srcIp) ? mostCommonPeer(events, srcIp) : null;
      if (!peer || !isIpLike(peer)) continue;
      dstIp = peer;
      const peerPort = mostCommonPort(events, srcIp, peer);
      port = peerPort;
      dstLabel = peerPort ? peer + ":" + peerPort : peer;
    }
    if (!isIpLike(srcIp)) continue;
    const severity = classifyEvent(ev, alerts);
    const isSuspect = severity === "suspect";

    srcCount.set(srcIp, (srcCount.get(srcIp) ?? 0) + 1);
    dstCount.set(dstLabel, (dstCount.get(dstLabel) ?? 0) + 1);
    if (isSuspect) {
      srcSuspect.set(srcIp, true);
      dstSuspect.set(dstLabel, true);
    }

    const key = `${srcIp}=>${dstLabel}`;
    const edge = edges.get(key);
    if (edge) {
      edge.count += 1;
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[edge.severity]) edge.severity = severity;
      if (port) edge.portSet.add(port);
    } else {
      const portSet = new Set<string>();
      if (port) portSet.add(port);
      edges.set(key, {
        key,
        srcIp,
        dstLabel,
        dstIp: t.dstIp || "대상 정보 없음",
        count: 1,
        severity,
        ports: [],
        portSet,
      });
    }
  }

  const topSrc = Array.from(srcCount.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, Math.max(0, maxSrc))
    .map(([id]) => id);
  const topDst = Array.from(dstCount.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, Math.max(0, maxDst))
    .map(([id]) => id);

  const srcSet = new Set(topSrc);
  const dstSet = new Set(topDst);

  const filteredEdges: RelationEdge[] = [];
  for (const edge of edges.values()) {
    if (!srcSet.has(edge.srcIp) || !dstSet.has(edge.dstLabel)) continue;
    filteredEdges.push({
      key: edge.key,
      srcIp: edge.srcIp,
      dstLabel: edge.dstLabel,
      dstIp: edge.dstIp,
      count: edge.count,
      severity: edge.severity,
      ports: Array.from(edge.portSet).sort((a, b) => Number(a) - Number(b) || a.localeCompare(b)),
    });
  }
  filteredEdges.sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));

  const nodes: RelationNode[] = [
    ...topSrc.map((ip) => ({
      id: `src:${ip}`,
      role: "src" as const,
      count: srcCount.get(ip) ?? 0,
      suspect: srcSuspect.get(ip) ?? false,
    })),
    ...topDst.map((label) => ({
      id: `dst:${label}`,
      role: "dst" as const,
      count: dstCount.get(label) ?? 0,
      suspect: dstSuspect.get(label) ?? false,
    })),
  ];

  return { nodes, edges: filteredEdges };
}

export interface SequenceStep {
  recordId: string;
  timestampMs: number | null;
  when: string | null;
  direction: "toServer" | "toClient";
  label: string;
  severity: EventSeverity;
  source: "log" | "packet";
}

export interface SequencePair {
  clientIp: string;
  serverIp: string;
}

function normalizeIp(value: string | null | undefined): string {
  return (value ?? "").trim();
}

function endpointIp(value: string): string {
  const ep = normalizeIp(value);
  if (!ep) return "";
  if (ep.startsWith("[") && ep.includes("]:")) return ep.slice(1, ep.indexOf("]:"));
  const i = ep.lastIndexOf(":");
  if (i > 0 && ep.indexOf(":") === i) return ep.slice(0, i);
  return ep;
}

function pairKey(a: string, b: string): string {
  return [a, b].sort((x, y) => x.localeCompare(y)).join("||");
}

function mostCommonPeer(events: UnifiedEvent[], ip: string): string | null {
  const counts = new Map<string, number>();
  for (const ev of events) {
    const t = trafficView(ev.record);
    const src = t.srcIp;
    const dst = rawDstOf(ev.record) ? t.dstIp : "";
    if (src === ip && dst && dst !== ip) counts.set(dst, (counts.get(dst) ?? 0) + 1);
    else if (dst === ip && src && src !== ip && isIpLike(src)) counts.set(src, (counts.get(src) ?? 0) + 1);
  }
  let best: string | null = null;
  let bestCount = -1;
  for (const [peer, count] of counts.entries()) {
    if (count > bestCount || (count === bestCount && (best === null || peer.localeCompare(best) < 0))) {
      best = peer;
      bestCount = count;
    }
  }
  return best;
}

export function pickSequencePair(
  events: UnifiedEvent[],
  _alerts: AlertItem[],
  selectedAlert: AlertItem | null,
  selectedRecord: RecordItem | null,
): SequencePair | null {
  if (selectedRecord) {
    const t = trafficView(selectedRecord);
    const hasDst = Boolean((selectedRecord.fields.dst ?? "").trim());
    if (hasDst && t.srcIp && t.dstIp && t.srcIp !== t.dstIp) {
      return { clientIp: t.srcIp, serverIp: t.dstIp };
    }
    const src = rawSrcIp(selectedRecord);
    if (src && isIpLike(src)) {
      const serverIp = mostCommonPeer(events, src);
      if (serverIp && isIpLike(serverIp)) return { clientIp: src, serverIp };
    }
  }

  if (selectedAlert) {
    const clientIp = normalizeIp(selectedAlert.track_value) || endpointIp(selectedAlert.track_value);
    if (clientIp) {
      const serverIp = mostCommonPeer(events, clientIp);
      if (serverIp) return { clientIp, serverIp };
    }
  }

  const counts = new Map<string, { a: string; b: string; count: number }>();
  for (const ev of events) {
    const t = trafficView(ev.record);
    if (!t.srcIp || !t.dstIp || t.srcIp === t.dstIp) continue;
    if (!isIpLike(t.srcIp) || !isIpLike(t.dstIp)) continue;
    const key = pairKey(t.srcIp, t.dstIp);
    const [a, b] = key.split("||");
    const item = counts.get(key);
    if (item) item.count += 1;
    else counts.set(key, { a, b, count: 1 });
  }
  let best: { a: string; b: string; count: number } | null = null;
  for (const item of counts.values()) {
    if (!best || item.count > best.count || (item.count === best.count && item.a < best.a)) {
      best = item;
    }
  }
  if (!best) return null;
  return { clientIp: best.a, serverIp: best.b };
}

const FLAG_LABELS: Record<string, string> = {
  S: "SYN",
  "S.": "SYN-ACK",
  SA: "SYN-ACK",
  "A.": "ACK",
  A: "ACK",
  R: "RST",
  "R.": "RST",
  RA: "RST-ACK",
  F: "FIN",
  "F.": "FIN",
  FA: "FIN-ACK",
  P: "PSH",
  "P.": "PSH-ACK",
  PA: "PSH-ACK",
  "FPU.": "FIN-PSH-URG-ACK",
};

function packetLabel(record: RecordItem): string {
  const flags = (record.fields.flags ?? "").trim().toUpperCase();
  const proto = (record.fields.protocol ?? record.fields.proto ?? record.kind ?? "패킷").trim();
  const flagLabel = flags ? (FLAG_LABELS[flags] ?? flags) : "";
  if (flagLabel) return `${proto} ${flagLabel}`;
  return proto || "패킷";
}

function logLabel(record: RecordItem): string {
  const kind = record.kind || "로그";
  const user = (record.fields.user ?? record.fields.username ?? "").trim();
  if (user) return `${kind} (${user})`;
  return kind;
}

function eventLabel(record: RecordItem): string {
  return record.source === "packet" ? packetLabel(record) : logLabel(record);
}

function rawSrcIp(record: RecordItem): string {
  const src = (record.fields.srcip ?? record.fields.src ?? "").trim();
  return endpointIp(src) || src;
}

function rawDstIp(record: RecordItem): string {
  const dst = (record.fields.dst ?? "").trim();
  return endpointIp(dst) || dst;
}

export function buildSequence(
  events: UnifiedEvent[],
  alerts: AlertItem[],
  pair: SequencePair,
  limit = 30,
): SequenceStep[] {
  const { clientIp, serverIp } = pair;
  if (!clientIp || !serverIp) return [];

  const matched = events.filter((ev) => {
    const src = rawSrcIp(ev.record);
    const dst = rawDstIp(ev.record);
    if (src === clientIp && dst === serverIp) return true;
    if (src === serverIp && dst === clientIp) return true;
    // 로그처럼 목적지 IP가 없는 이벤트는 출발지 IP가 쌍에 속하면 포함한다.
    if (!dst && src === clientIp) return true;
    return false;
  });

  matched.sort((a, b) => {
    const am = a.timestampMs;
    const bm = b.timestampMs;
    if (am !== null && bm !== null && am !== bm) return am - bm;
    if (am !== null && bm === null) return -1;
    if (am === null && bm !== null) return 1;
    return a.record.line_number - b.record.line_number;
  });

  const max = Math.max(0, Math.floor(limit));
  return matched.slice(0, max).map((ev) => {
    const src = rawSrcIp(ev.record);
    return {
      recordId: ev.record.record_id,
      timestampMs: ev.timestampMs,
      when: ev.when,
      direction: src === clientIp ? "toServer" : "toClient",
      label: eventLabel(ev.record),
      severity: classifyEvent(ev, alerts),
      source: ev.record.source,
    };
  });
}

function relationEndpoints(ev: UnifiedEvent, events?: UnifiedEvent[]): { srcIp: string; dstIp: string; dstLabel: string } | null {
  const t = trafficView(ev.record);
  if (rawDstOf(ev.record) && isIpLike(t.dstIp || "")) {
    return { srcIp: t.srcIp, dstIp: t.dstIp, dstLabel: t.dstLabel };
  }
  if (!events || !isIpLike(t.srcIp)) return null;
  const peer = mostCommonPeer(events, t.srcIp);
  if (!peer || !isIpLike(peer)) return null;
  const port = mostCommonPort(events, t.srcIp, peer);
  return { srcIp: t.srcIp, dstIp: peer, dstLabel: port ? peer + ":" + port : peer };
}

export function eventInRelationNode(ev: UnifiedEvent, node: RelationNode, events?: UnifiedEvent[]): boolean {
  const t = trafficView(ev.record);
  if (node.role === "src") return t.srcIp === node.id.slice("src:".length);
  const label = node.id.slice("dst:".length);
  const ends = relationEndpoints(ev, events);
  if (!ends) return t.dstLabel === label;
  return ends.dstLabel === label || ends.dstIp === label;
}

export function eventInRelationEdge(ev: UnifiedEvent, edge: RelationEdge, events?: UnifiedEvent[]): boolean {
  const ends = relationEndpoints(ev, events);
  if (!ends) {
    const t = trafficView(ev.record);
    return t.srcIp === edge.srcIp && t.dstLabel === edge.dstLabel;
  }
  return ends.srcIp === edge.srcIp && ends.dstLabel === edge.dstLabel;
}
