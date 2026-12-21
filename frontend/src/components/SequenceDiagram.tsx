import { useMemo } from "react";
import type { CSSProperties } from "react";
import type { AlertItem, UnifiedEvent } from "../types/api";
import { buildSequence, pickSequencePair, type SequenceStep } from "../utils/visualGraphs";
import { formatClockInZone, formatWhenInZone } from "../utils/time";

interface Props {
  events: UnifiedEvent[];
  alerts: AlertItem[];
  selectedAlert: AlertItem | null;
  selectedRecordId: string | null;
  timeZone: string;
}

const MONO = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

const wrap: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: "8px",
  minHeight: 0,
};

function colorOf(step: SequenceStep): string {
  if (step.severity === "suspect") return "#ef4444";
  if (step.severity === "fail") return "#f59e0b";
  return "#6b7280";
}

export function SequenceDiagram({ events, alerts, selectedAlert, selectedRecordId, timeZone }: Props) {
  const selectedRecord = useMemo(
    () => (selectedRecordId ? events.find((e) => e.record.record_id === selectedRecordId)?.record ?? null : null),
    [events, selectedRecordId],
  );

  const pair = useMemo(
    () => pickSequencePair(events, alerts, selectedAlert, selectedRecord),
    [events, alerts, selectedAlert, selectedRecord],
  );

  const steps = useMemo(
    () => (pair ? buildSequence(events, alerts, pair) : []),
    [events, alerts, pair],
  );

  const leftX = 120;
  const rightX = 420;
  const top = 36;
  const rowH = 28;
  const height = Math.max(90, top + steps.length * rowH + 20);

  return (
    <div style={wrap} aria-label="대화 흐름도">
      <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "11px", color: "#9ca3af", flexWrap: "wrap" }}>
        <span style={{ color: "#e5e7eb", fontWeight: 600 }}>대화 흐름도</span>
        {pair ? (
          <span className="mono" style={{ fontFamily: MONO, color: "#d1d5db" }}>
            {pair.clientIp} {"<->"} {pair.serverIp}
          </span>
        ) : (
          <span>선택된 경고/레코드 기준이 없으면 최다 통신 IP 쌍을 표시합니다.</span>
        )}
      </div>

      {!pair || steps.length === 0 ? (
        <div style={{ padding: "16px", fontSize: "12px", color: "#6b7280", textAlign: "center", border: "1px solid #2a303a", borderRadius: "6px", backgroundColor: "#0f1115" }}>
          표시할 대화 흐름이 없습니다.
        </div>
      ) : (
        <div style={{ border: "1px solid #2a303a", borderRadius: "6px", backgroundColor: "#0f1115", overflow: "auto" }}>
          <svg width="100%" viewBox={`0 0 560 ${height}`} role="img" aria-label="시간순 대화 흐름도" style={{ display: "block", minWidth: "520px", minHeight: `${height}px` }}>
            <defs>
              <marker id="seq-arrow-normal" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                <path d="M0,0 L8,3 L0,6 Z" fill="#6b7280" />
              </marker>
              <marker id="seq-arrow-fail" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                <path d="M0,0 L8,3 L0,6 Z" fill="#f59e0b" />
              </marker>
              <marker id="seq-arrow-suspect" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                <path d="M0,0 L8,3 L0,6 Z" fill="#ef4444" />
              </marker>
            </defs>

            <text x={leftX} y={16} textAnchor="middle" fill="#e5e7eb" fontSize="11" fontFamily={MONO}>{pair.clientIp}</text>
            <text x={rightX} y={16} textAnchor="middle" fill="#e5e7eb" fontSize="11" fontFamily={MONO}>{pair.serverIp}</text>
            <line x1={leftX} y1={24} x2={leftX} y2={height - 10} stroke="#2a303a" strokeWidth="1" />
            <line x1={rightX} y1={24} x2={rightX} y2={height - 10} stroke="#2a303a" strokeWidth="1" />

            {steps.map((step, idx) => {
              const y = top + idx * rowH;
              const toServer = step.direction === "toServer";
              const x1 = toServer ? leftX : rightX;
              const x2 = toServer ? rightX - 6 : leftX + 6;
              const color = colorOf(step);
              const marker = step.severity === "suspect" ? "url(#seq-arrow-suspect)" : step.severity === "fail" ? "url(#seq-arrow-fail)" : "url(#seq-arrow-normal)";
              const labelX = (leftX + rightX) / 2;
              const active = selectedRecordId === step.recordId;
              return (
                <g key={`${step.recordId}-${idx}`}>
                  <text x={8} y={y + 4} fill="#9ca3af" fontSize="9" fontFamily={MONO}>{step.timestampMs !== null ? formatClockInZone(step.timestampMs, timeZone) : formatWhenInZone(step.when, timeZone)}</text>
                  <line x1={x1} y1={y} x2={x2} y2={y} stroke={color} strokeWidth={active ? 2 : 1.25} markerEnd={marker} />
                  <text x={labelX} y={y - 5} textAnchor="middle" fill={active ? "#e5e7eb" : color} fontSize="10" fontFamily={MONO}>
                    {step.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </div>
  );
}

export default SequenceDiagram;
