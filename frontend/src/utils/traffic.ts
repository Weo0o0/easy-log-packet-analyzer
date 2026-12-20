import type { RecordItem } from "../types/api";

export interface TrafficView {
  srcIp: string;
  dstIp: string;
  dstPort: string | null;
  dstLabel: string;
}

function clean(value: string | null | undefined): string {
  return (value ?? "").trim();
}

function endpointIp(value: string): string {
  const ep = clean(value);
  if (!ep) return "";
  if (ep.startsWith("[") && ep.includes("]:")) return ep.slice(1, ep.indexOf("]:"));
  const i = ep.lastIndexOf(":");
  if (i > 0 && ep.indexOf(":") === i) return ep.slice(0, i);
  return ep;
}

function endpointPort(value: string): string {
  const ep = clean(value);
  if (!ep) return "";
  if (ep.startsWith("[") && ep.includes("]:")) return ep.slice(ep.indexOf("]:") + 2);
  const i = ep.lastIndexOf(":");
  if (i > 0 && ep.indexOf(":") === i) return ep.slice(i + 1);
  return "";
}

function parsePort(value: string | null | undefined): number | null {
  const v = clean(value);
  if (!/^\d+$/.test(v)) return null;
  const n = Number(v);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}

function fallbackSrc(record: RecordItem): string {
  const ip = clean(record.fields.srcip) || clean(record.fields.src);
  if (ip) return endpointIp(ip) || ip;
  const kind = clean(record.kind);
  return kind || "출발지 정보 없음";
}

function fallbackDstIp(record: RecordItem): string {
  const dst = clean(record.fields.dst);
  const ip = endpointIp(dst) || dst;
  if (ip) return ip;
  const kind = clean(record.kind);
  return kind || "대상 정보 없음";
}

export function trafficView(record: RecordItem): TrafficView {
  const srcRaw = clean(record.fields.srcip) || clean(record.fields.src);
  const dstRaw = clean(record.fields.dst);
  const srcIp = endpointIp(srcRaw) || srcRaw || fallbackSrc(record);
  const dstIp = endpointIp(dstRaw) || dstRaw || fallbackDstIp(record);
  const sport = parsePort(record.fields.sport ?? record.fields.srcport);
  const dport = parsePort(record.fields.dport ?? endpointPort(dstRaw));

  const isResponse = sport !== null && dport !== null && sport < dport && sport < 32768;
  if (isResponse) {
    const servicePort = String(sport);
    const clientIp = dstIp || fallbackSrc(record);
    const serverIp = srcIp || fallbackDstIp(record);
    return {
      srcIp: clientIp,
      dstIp: serverIp,
      dstPort: servicePort,
      dstLabel: `${serverIp}:${servicePort}`,
    };
  }

  const dstPort = dport !== null ? String(dport) : (clean(record.fields.dport) || endpointPort(dstRaw) || null);
  return {
    srcIp,
    dstIp,
    dstPort,
    dstLabel: dstPort ? `${dstIp}:${dstPort}` : dstIp,
  };
}

export function trafficViewFromEventFields(fields: Record<string, string | null>, kind: string): TrafficView {
  return trafficView({
    record_id: "",
    source: "packet",
    line_number: 0,
    kind,
    fields,
    raw: "",
  });
}
