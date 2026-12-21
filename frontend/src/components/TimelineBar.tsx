import { useMemo } from "react";
import type { CSSProperties } from "react";
import type { AlertItem, TimelineBarProps, UnifiedEvent } from "../types/api";
import { buildWaveBuckets } from "../utils/visualGraphs";
import { formatClockInZone } from "../utils/time";

const MAX_BUCKETS = 20;
const MONO_FONT = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

export interface TimelineBucket {
  index: number;
  startMs: number;
  endMs: number;
  count: number;
  hasEvidence: boolean;
  events: UnifiedEvent[];
}

export function buildTimelineBuckets(events: UnifiedEvent[]): TimelineBucket[] {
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

  if (minMs === maxMs) {
    return [
      {
        index: 0,
        startMs: minMs,
        endMs: maxMs,
        count: timed.length,
        hasEvidence: timed.some((ev) => ev.isEvidence),
        events: timed,
      },
    ];
  }

  const span = maxMs - minMs;
  const bucketCount = MAX_BUCKETS;
  const step = span / bucketCount;
  const buckets: TimelineBucket[] = Array.from({ length: bucketCount }, (_, index) => ({
    index,
    startMs: Math.round(minMs + step * index),
    endMs: Math.round(minMs + step * (index + 1)),
    count: 0,
    hasEvidence: false,
    events: [],
  }));

  for (const ev of timed) {
    const rawIdx = Math.floor(((ev.timestampMs - minMs) / span) * bucketCount);
    const idx = Math.min(bucketCount - 1, Math.max(0, rawIdx));
    const bucket = buckets[idx];
    bucket.count += 1;
    if (ev.isEvidence) bucket.hasEvidence = true;
    bucket.events.push(ev);
  }

  return buckets;
}

const containerStyle: CSSProperties = {
  height: "72px",
  minHeight: "72px",
  flexShrink: 0,
  display: "flex",
  flexDirection: "column",
  justifyContent: "space-between",
  gap: "4px",
  padding: "6px 10px",
  backgroundColor: "#161a20",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  boxSizing: "border-box",
  wordBreak: "keep-all",
};

const headerStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
  fontSize: "11px",
  lineHeight: 1.2,
  color: "#9ca3af",
};

const legendStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "10px",
  flexShrink: 0,
};

const legendItemStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: "4px",
};

const dotBaseStyle: CSSProperties = {
  width: "6px",
  height: "6px",
  borderRadius: "2px",
  display: "inline-block",
  flexShrink: 0,
};

const barsRowStyle: CSSProperties = {
  flex: 1,
  minHeight: 0,
  display: "flex",
  alignItems: "stretch",
  gap: "2px",
};

interface Props extends TimelineBarProps {
  alerts?: AlertItem[];
}

export function TimelineBar({
  events,
  selectedBucketIndex,
  onSelectBucket,
  timeZone,
  alerts = [],
}: Props) {
  const buckets = useMemo(() => buildWaveBuckets(events, alerts, MAX_BUCKETS), [events, alerts]);
  const maxCount = useMemo(() => {
    let max = 0;
    for (const bucket of buckets) if (bucket.total > max) max = bucket.total;
    return max;
  }, [buckets]);

  const selectedBucket =
    selectedBucketIndex !== null ? buckets[selectedBucketIndex] ?? null : null;

  return (
    <section
      className="timeline-bar"
      aria-label="시간대별 사건 파형"
      style={containerStyle}
    >
      <div style={headerStyle}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: 0 }}>
          <span style={{ color: "#e5e7eb", fontWeight: 600 }}>시간대별 사건 파형</span>
          {buckets.length > 0 && (
            <span className="monospace" style={{ fontFamily: MONO_FONT, color: "#9ca3af" }}>
              {formatClockInZone(buckets[0].startMs, timeZone)} ~{" "}
              {formatClockInZone(buckets[buckets.length - 1].endMs, timeZone)}
            </span>
          )}
          {selectedBucket && (
            <button
              type="button"
              onClick={() => onSelectBucket(null)}
              style={{
                padding: "1px 6px",
                fontSize: "11px",
                color: "#e5e7eb",
                backgroundColor: "#1c2129",
                border: "1px solid #3b82f6",
                borderRadius: "4px",
                cursor: "pointer",
              }}
            >
              시간대 필터 해제 ({selectedBucket.total}건)
            </button>
          )}
        </div>

        <div style={legendStyle}>
          <span style={legendItemStyle}>
            <span style={{ ...dotBaseStyle, backgroundColor: "#4b5563" }} aria-hidden="true" />
            <span>정상</span>
          </span>
          <span style={legendItemStyle}>
            <span style={{ ...dotBaseStyle, backgroundColor: "#f59e0b" }} aria-hidden="true" />
            <span>실패·스캔</span>
          </span>
          <span style={legendItemStyle}>
            <span style={{ ...dotBaseStyle, backgroundColor: "#ef4444" }} aria-hidden="true" />
            <span>침해 의심·성공</span>
          </span>
        </div>
      </div>

      {buckets.length === 0 ? (
        <div
          style={{
            flex: 1,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: "12px",
            color: "#6b7280",
          }}
        >
          시간 정보가 있는 이벤트가 없습니다.
        </div>
      ) : (
        <div role="group" aria-label="시간 구간 파형" style={barsRowStyle}>
          {buckets.map((bucket) => {
            const isSelected = selectedBucketIndex === bucket.index;
            const isEmpty = bucket.total === 0;
            const scale = isEmpty || maxCount === 0 ? 0 : Math.max(18, Math.round((bucket.total / maxCount) * 100));
            const normalPct = bucket.total > 0 ? (bucket.normal / bucket.total) * scale : 0;
            const failPct = bucket.total > 0 ? (bucket.fail / bucket.total) * scale : 0;
            const suspectPct = bucket.total > 0 ? (bucket.suspect / bucket.total) * scale : 0;
            const label = `구간 ${bucket.index + 1} (${formatClockInZone(bucket.startMs, timeZone)}~${formatClockInZone(bucket.endMs, timeZone)}): ${bucket.total}건, 정상 ${bucket.normal}건, 실패·스캔 ${bucket.fail}건, 침해 의심·성공 ${bucket.suspect}건`;

            return (
              <button
                key={bucket.index}
                type="button"
                className={`timeline-bucket${isSelected ? " is-selected" : ""}`}
                disabled={isEmpty}
                aria-pressed={isSelected}
                aria-label={label}
                onClick={() => onSelectBucket(isSelected ? null : bucket.index)}
                style={{
                  flex: 1,
                  minWidth: 0,
                  height: "100%",
                  padding: "2px 1px 0",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "flex-end",
                  alignItems: "stretch",
                  backgroundColor: isSelected ? "#1c2129" : "transparent",
                  border: isSelected ? "1px solid #3b82f6" : "1px solid transparent",
                  borderRadius: "3px",
                  cursor: isEmpty ? "default" : "pointer",
                }}
              >
                <span aria-hidden="true" style={{ display: "block", width: "100%", height: `${suspectPct}%`, backgroundColor: "#ef4444" }} />
                <span aria-hidden="true" style={{ display: "block", width: "100%", height: `${failPct}%`, backgroundColor: "#f59e0b" }} />
                <span aria-hidden="true" style={{ display: "block", width: "100%", height: `${normalPct}%`, backgroundColor: "#4b5563" }} />
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}

export default TimelineBar;
