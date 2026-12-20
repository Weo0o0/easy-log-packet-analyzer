import { useMemo, useState } from "react";
import type { CSSProperties } from "react";
import type { EvidenceStep, RecordItem } from "../types/api";
import { formatClockInZone } from "../utils/time";
import { trafficView } from "../utils/traffic";

interface Props {
  steps: EvidenceStep[];
  recordsByNumber: Map<number, RecordItem>;
  currentIndex: number;
  onSelectIndex: (index: number) => void;
  timeZone: string;
}

interface Group {
  key: string;
  srcIp: string;
  dstIp: string;
  ports: number[];
  indices: number[];
}

const box: CSSProperties = {
  border: "1px solid #2a303a",
  borderRadius: "6px",
  backgroundColor: "#0f1115",
  padding: "8px",
  display: "flex",
  flexDirection: "column",
  gap: "6px",
  maxHeight: "180px",
  overflowY: "auto",
};

function portSummary(ports: number[]): string {
  if (ports.length === 0) return "";
  const uniq = Array.from(new Set(ports)).sort((a, b) => a - b);
  if (uniq.length === 1) return `:${uniq[0]}`;
  const min = uniq[0];
  const max = uniq[uniq.length - 1];
  return ` 포트 ${uniq.length}개 (${min}~${max})`;
}

function recordWhenMs(record: RecordItem | undefined): number | null {
  if (!record) return null;
  const raw = (record.fields.time ?? "").trim();
  if (!raw) return null;
  if (/^\d+(\.\d+)?$/.test(raw)) {
    const n = Number(raw);
    if (!Number.isFinite(n)) return null;
    return n > 1e12 ? n : n * 1000;
  }
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

function stepWhenLabel(step: EvidenceStep, record: RecordItem | undefined, timeZone: string): string {
  if (step.when) {
    const ms = Date.parse(step.when);
    if (Number.isFinite(ms)) return formatClockInZone(ms, timeZone);
    const m = /T(\d{2}:\d{2}:\d{2})/.exec(step.when);
    if (m) return m[1];
  }
  const ms = recordWhenMs(record);
  if (ms !== null) return formatClockInZone(ms, timeZone);
  if (step.when_text && step.when_text !== "시각 정보 없음") return step.when_text;
  return "-";
}

export function EvidenceGroupList({ steps, recordsByNumber, currentIndex, onSelectIndex, timeZone }: Props) {
  const [openKey, setOpenKey] = useState<string | null>(null);
  const groups = useMemo(() => {
    const map = new Map<string, Group>();
    steps.forEach((step, idx) => {
      const rec = recordsByNumber.get(step.number);
      const t = rec ? trafficView(rec) : { srcIp: "출발지 정보 없음", dstIp: "대상 정보 없음", dstPort: null, dstLabel: "대상 정보 없음" };
      const key = `${t.srcIp}=>${t.dstIp}`;
      const g = map.get(key);
      const port = t.dstPort && /^\d+$/.test(t.dstPort) ? Number(t.dstPort) : null;
      if (g) {
        g.indices.push(idx);
        if (port !== null) g.ports.push(port);
      } else {
        map.set(key, { key, srcIp: t.srcIp, dstIp: t.dstIp, ports: port !== null ? [port] : [], indices: [idx] });
      }
    });
    return Array.from(map.values()).sort((a, b) => b.indices.length - a.indices.length || a.key.localeCompare(b.key));
  }, [steps, recordsByNumber]);

  if (steps.length === 0) return null;

  return (
    <div style={box} aria-label="근거 자동 그룹화">
      <div style={{ fontSize: "11px", color: "#9ca3af", display: "flex", justifyContent: "space-between", gap: "8px" }}>
        <span>근거 자동 그룹화</span>
        <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" }}>{groups.length}개 묶음 / {steps.length}건</span>
      </div>
      {groups.map((g) => {
        const isOpen = openKey === g.key;
        const hasCurrent = g.indices.includes(currentIndex);
        const label = `${g.srcIp} -> ${g.dstIp}${portSummary(g.ports)}`;
        return (
          <div key={g.key} style={{ border: "1px solid #2a303a", borderRadius: "6px", backgroundColor: "#161a20" }}>
            <button
              type="button"
              onClick={() => setOpenKey(isOpen ? null : g.key)}
              aria-expanded={isOpen}
              style={{
                width: "100%",
                display: "flex",
                alignItems: "center",
                gap: "8px",
                padding: "6px 8px",
                background: "transparent",
                border: "none",
                color: "#e5e7eb",
                textAlign: "left",
                cursor: "pointer",
                fontSize: "12px",
              }}
            >
              <span style={{ color: "#9ca3af", width: "12px", flexShrink: 0 }}>{isOpen ? "▼" : "▶"}</span>
              <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {label}
              </span>
              <span style={{ marginLeft: "auto", fontSize: "11px", color: hasCurrent ? "#3b82f6" : "#9ca3af", flexShrink: 0 }}>
                {g.indices.length}건
              </span>
            </button>
            {isOpen && (
              <ul style={{ listStyle: "none", margin: 0, padding: "0 8px 8px 28px", display: "flex", flexDirection: "column", gap: "4px" }}>
                {g.indices.map((idx) => {
                  const step = steps[idx];
                  const rec = recordsByNumber.get(step.number);
                  const t = rec ? trafficView(rec) : null;
                  const when = stepWhenLabel(step, rec, timeZone);
                  const active = idx === currentIndex;
                  const port = t?.dstPort ? `:${t.dstPort}` : "";
                  return (
                    <li key={`${g.key}-${step.number}-${idx}`}>
                      <button
                        type="button"
                        onClick={() => onSelectIndex(idx)}
                        style={{
                          width: "100%",
                          display: "flex",
                          gap: "8px",
                          padding: "4px 6px",
                          fontSize: "11px",
                          color: active ? "#e5e7eb" : "#9ca3af",
                          backgroundColor: active ? "#1c2129" : "transparent",
                          border: active ? "1px solid #3b82f6" : "1px solid #2a303a",
                          borderRadius: "4px",
                          cursor: "pointer",
                          textAlign: "left",
                        }}
                      >
                        <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", color: "#e5e7eb" }}>#{step.number}</span>
                        <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" }}>{when}</span>
                        <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", color: "#d1d5db" }}>{port || "-"}</span>
                        <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{step.explanation || step.summary}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        );
      })}
    </div>
  );
}
