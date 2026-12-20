import { useMemo, useState } from "react";
import type { CSSProperties } from "react";
import type { UnifiedEvent } from "../types/api";
import { formatClockInZone } from "../utils/time";
import { trafficView } from "../utils/traffic";

export interface HeatmapFilter {
  key: string;
  srcIp: string;
  dstLabel: string;
  label: string;
}

interface Props {
  events: UnifiedEvent[];
  timeZone: string;
  filter: HeatmapFilter | null;
  onFilterChange: (next: HeatmapFilter | null) => void;
}

interface Cell {
  srcIp: string;
  dstLabel: string;
  count: number;
}

const wrap: CSSProperties = {
  flexShrink: 0,
  backgroundColor: "#161a20",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  padding: "8px 10px",
  display: "flex",
  flexDirection: "column",
  gap: "8px",
};

export function Heatmap({ events, timeZone, filter, onFilterChange }: Props) {
  const [open, setOpen] = useState(false);

  const { rows, cols, cellMap, maxCount, timeRange } = useMemo(() => {
    const map = new Map<string, Cell>();
    const rowSet = new Set<string>();
    const colSet = new Set<string>();
    let minMs = Number.POSITIVE_INFINITY;
    let maxMs = Number.NEGATIVE_INFINITY;
    for (const ev of events) {
      const t = trafficView(ev.record);
      rowSet.add(t.srcIp);
      colSet.add(t.dstLabel);
      const key = `${t.srcIp}=>${t.dstLabel}`;
      const c = map.get(key);
      if (c) c.count += 1;
      else map.set(key, { srcIp: t.srcIp, dstLabel: t.dstLabel, count: 1 });
      if (ev.timestampMs !== null) {
        if (ev.timestampMs < minMs) minMs = ev.timestampMs;
        if (ev.timestampMs > maxMs) maxMs = ev.timestampMs;
      }
    }
    const rows = Array.from(rowSet).sort((a, b) => {
      const ca = Array.from(colSet).reduce((n, col) => n + (map.get(`${a}=>${col}`)?.count ?? 0), 0);
      const cb = Array.from(colSet).reduce((n, col) => n + (map.get(`${b}=>${col}`)?.count ?? 0), 0);
      return cb - ca || a.localeCompare(b);
    }).slice(0, 8);
    const cols = Array.from(colSet).sort((a, b) => {
      const ca = rows.reduce((n, row) => n + (map.get(`${row}=>${a}`)?.count ?? 0), 0);
      const cb = rows.reduce((n, row) => n + (map.get(`${row}=>${b}`)?.count ?? 0), 0);
      return cb - ca || a.localeCompare(b);
    }).slice(0, 10);
    let maxCount = 0;
    for (const c of map.values()) if (c.count > maxCount) maxCount = c.count;
    const range = Number.isFinite(minMs) && Number.isFinite(maxMs)
      ? `${formatClockInZone(minMs, timeZone)} ~ ${formatClockInZone(maxMs, timeZone)}`
      : "시간 정보 없음";
    return { rows, cols, cellMap: map, maxCount, timeRange: range };
  }, [events, timeZone]);

  return (
    <div style={wrap} aria-label="히트맵">
      <div style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "11px", color: "#9ca3af" }}>
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-controls="heatmap-panel"
          style={{
            padding: "2px 8px",
            fontSize: "11px",
            color: "#e5e7eb",
            backgroundColor: "#1c2129",
            border: "1px solid #2a303a",
            borderRadius: "6px",
            cursor: "pointer",
          }}
        >
          {open ? "히트맵 접기" : "히트맵 펼치기"}
        </button>
        <span style={{ color: "#e5e7eb", fontWeight: 600 }}>출발지/대상 히트맵</span>
        <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" }}>{timeRange}</span>
        {filter && (
          <>
            <span style={{ display: "inline-flex", alignItems: "center", gap: "6px", padding: "2px 8px", border: "1px solid #3b82f6", borderRadius: "6px", backgroundColor: "#1c2129", color: "#e5e7eb" }}>
              필터: <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" }}>{filter.label}</span>
            </span>
            <button
              type="button"
              onClick={() => onFilterChange(null)}
              style={{ padding: "2px 8px", fontSize: "11px", color: "#e5e7eb", backgroundColor: "#0f1115", border: "1px solid #2a303a", borderRadius: "6px", cursor: "pointer" }}
            >
              초기화
            </button>
          </>
        )}
      </div>

      {open && (
        <div id="heatmap-panel" style={{ maxHeight: "140px", overflow: "auto", border: "1px solid #2a303a", borderRadius: "6px", backgroundColor: "#0f1115" }}>
          {rows.length === 0 || cols.length === 0 ? (
            <div style={{ padding: "16px", fontSize: "12px", color: "#6b7280", textAlign: "center" }}>표시할 데이터가 없습니다.</div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "11px", minWidth: "480px" }}>
              <thead>
                <tr>
                  <th style={{ position: "sticky", top: 0, left: 0, zIndex: 2, textAlign: "left", padding: "6px 8px", backgroundColor: "#1c2129", borderBottom: "1px solid #2a303a", borderRight: "1px solid #2a303a", color: "#9ca3af" }}>출발지 IP \ 대상</th>
                  {cols.map((col) => (
                    <th key={col} className="mono" style={{ position: "sticky", top: 0, zIndex: 1, textAlign: "center", padding: "6px 8px", backgroundColor: "#1c2129", borderBottom: "1px solid #2a303a", color: "#9ca3af", fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", whiteSpace: "nowrap" }}>{col}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row}>
                    <th className="mono" style={{ position: "sticky", left: 0, zIndex: 1, textAlign: "left", padding: "6px 8px", backgroundColor: "#161a20", borderBottom: "1px solid #2a303a", borderRight: "1px solid #2a303a", color: "#d1d5db", fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", whiteSpace: "nowrap" }}>{row}</th>
                    {cols.map((col) => {
                      const cell = cellMap.get(`${row}=>${col}`);
                      const count = cell?.count ?? 0;
                      const ratio = maxCount > 0 ? count / maxCount : 0;
                      const alpha = count === 0 ? 0 : 0.12 + ratio * 0.75;
                      const isActive = filter?.key === `${row}=>${col}`;
                      return (
                        <td key={col} style={{ padding: "2px", borderBottom: "1px solid #2a303a", textAlign: "center" }}>
                          <button
                            type="button"
                            disabled={count === 0}
                            onClick={() => onFilterChange(isActive ? null : { key: `${row}=>${col}`, srcIp: row, dstLabel: col, label: `${row} -> ${col}` })}
                            aria-pressed={isActive}
                            aria-label={`${row}에서 ${col}로 ${count}건`}
                            style={{
                              width: "100%",
                              minWidth: "44px",
                              minHeight: "28px",
                              padding: "4px 6px",
                              fontSize: "11px",
                              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
                              color: count === 0 ? "#6b7280" : "#e5e7eb",
                              backgroundColor: count === 0 ? "#0f1115" : `rgba(59, 130, 246, ${alpha.toFixed(2)})`,
                              border: isActive ? "1px solid #f59e0b" : "1px solid #2a303a",
                              borderRadius: "4px",
                              cursor: count === 0 ? "default" : "pointer",
                            }}
                          >
                            {count > 0 ? count : "-"}
                          </button>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}
