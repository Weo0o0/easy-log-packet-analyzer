import { useEffect, useRef } from "react";
import type { CSSProperties, KeyboardEvent } from "react";
import type { EventTableProps, RecordItem } from "../types/api";

const MONO_FONT = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

function formatWhen(when: string | null): string {
  if (!when) return "-";
  const match = /T(\d{2}:\d{2}:\d{2})/.exec(when);
  if (match) return match[1];
  return when;
}

function summarizeRecord(record: RecordItem): { text: string; mono: boolean } {
  const f = record.fields;
  const src = f.src ?? f.srcip ?? null;
  const dst = f.dst ?? null;
  const sport = f.sport ?? f.srcport ?? null;
  const dport = f.dport ?? null;

  if (src && dst) {
    const left = sport ? `${src}:${sport}` : src;
    const right = dport ? `${dst}:${dport}` : dst;
    const extra = f.flags ? ` [${f.flags}]` : "";
    return { text: `${left} -> ${right}${extra}`, mono: true };
  }

  if (src && f.method && f.path) {
    const status = f.status ? ` (${f.status})` : "";
    return { text: `${src} ${f.method} ${f.path}${status}`, mono: true };
  }

  if (src && f.user) {
    const endpoint = sport ? `${src}:${sport}` : src;
    return { text: `${f.user} @ ${endpoint}`, mono: true };
  }

  if (src) {
    return { text: sport ? `${src}:${sport}` : src, mono: true };
  }

  if (f.user) {
    return { text: `계정 ${f.user}`, mono: false };
  }

  if (f.summary) {
    return { text: f.summary, mono: false };
  }

  if (f.message) {
    return { text: f.message, mono: false };
  }

  return { text: "-", mono: false };
}

function conversationStateColor(state: string): string {
  if (state === "SF") return "#22c55e";
  if (state === "REJ" || state === "RSTO" || state === "RSTR" || state === "S0") {
    return "#f59e0b";
  }
  return "#9ca3af";
}

const wrapStyle: CSSProperties = {
  flex: 1,
  minHeight: 0,
  overflow: "auto",
  backgroundColor: "#161a20",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  wordBreak: "keep-all",
};

const tableStyle: CSSProperties = {
  width: "100%",
  borderCollapse: "collapse",
  fontSize: "12px",
  color: "#e5e7eb",
  tableLayout: "fixed",
};

const thStyle: CSSProperties = {
  position: "sticky",
  top: 0,
  zIndex: 1,
  textAlign: "left",
  padding: "8px 10px",
  fontWeight: 600,
  color: "#9ca3af",
  backgroundColor: "#1c2129",
  borderBottom: "1px solid #2a303a",
  whiteSpace: "nowrap",
};

const tdStyle: CSSProperties = {
  padding: "7px 10px",
  borderBottom: "1px solid #2a303a",
  verticalAlign: "middle",
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
};

const badgeStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: "5px",
  padding: "1px 6px",
  fontSize: "11px",
  borderRadius: "4px",
  border: "1px solid #2a303a",
  backgroundColor: "#0f1115",
  color: "#e5e7eb",
};

const dotStyle: CSSProperties = {
  width: "6px",
  height: "6px",
  borderRadius: "50%",
  display: "inline-block",
  flexShrink: 0,
};

export function EventTable({
  events,
  conversations,
  segment,
  selectedRecordId,
  onSelectRecord,
  highlightedRecordId = null,
  scrollRequestKey = 0,
}: EventTableProps) {
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());

  useEffect(() => {
    if (segment === "conversation" || scrollRequestKey <= 0) return;
    const targetId = highlightedRecordId ?? selectedRecordId;
    if (!targetId) return;
    const rowEl = rowRefs.current.get(targetId);
    if (rowEl && typeof rowEl.scrollIntoView === "function") {
      rowEl.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [highlightedRecordId, selectedRecordId, scrollRequestKey, segment]);
  const handleRowKeyDown = (
    event: KeyboardEvent<HTMLTableRowElement>,
    record: RecordItem,
  ) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelectRecord(record);
    }
  };

  if (segment === "conversation") {
    return (
      <div className="event-table-wrap" style={wrapStyle}>
        <table className="event-table conversation-table" style={tableStyle}>
          <thead>
            <tr>
              <th scope="col" style={{ ...thStyle, width: "110px" }}>프로토콜</th>
              <th scope="col" style={{ ...thStyle, width: "26%" }}>출발지 A</th>
              <th scope="col" style={{ ...thStyle, width: "26%" }}>목적지 B</th>
              <th scope="col" style={{ ...thStyle, width: "110px" }}>상태</th>
              <th scope="col" style={{ ...thStyle, width: "90px", textAlign: "right" }}>패킷 수</th>
              <th scope="col" style={{ ...thStyle, width: "100px", textAlign: "right" }}>바이트</th>
            </tr>
          </thead>
          <tbody>
            {conversations.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  style={{ ...tdStyle, textAlign: "center", color: "#6b7280", padding: "24px 12px" }}
                >
                  표시할 대화가 없습니다.
                </td>
              </tr>
            ) : (
              conversations.map((conv) => (
                <tr key={conv.uid} className="conversation-row">
                  <td style={tdStyle} title={conv.service || conv.protocol}>
                    {conv.protocol}
                    {conv.service && conv.service !== conv.protocol ? ` (${conv.service})` : ""}
                  </td>
                  <td
                    className="monospace"
                    style={{ ...tdStyle, fontFamily: MONO_FONT }}
                    title={conv.a}
                  >
                    {conv.a}
                  </td>
                  <td
                    className="monospace"
                    style={{ ...tdStyle, fontFamily: MONO_FONT }}
                    title={conv.b}
                  >
                    {conv.b}
                  </td>
                  <td style={tdStyle}>
                    <span style={badgeStyle}>
                      <span
                        aria-hidden="true"
                        style={{ ...dotStyle, backgroundColor: conversationStateColor(conv.state) }}
                      />
                      <span>{conv.state || "-"}</span>
                    </span>
                  </td>
                  <td
                    className="monospace"
                    style={{ ...tdStyle, fontFamily: MONO_FONT, textAlign: "right" }}
                  >
                    {conv.packets}
                  </td>
                  <td
                    className="monospace"
                    style={{ ...tdStyle, fontFamily: MONO_FONT, textAlign: "right" }}
                  >
                    {conv.bytes}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div className="event-table-wrap" style={wrapStyle}>
      <table className="event-table" style={tableStyle}>
        <thead>
          <tr>
            <th scope="col" style={{ ...thStyle, width: "92px" }}>시각</th>
            <th scope="col" style={{ ...thStyle, width: "118px" }}>출처</th>
            <th scope="col" style={{ ...thStyle, width: "120px" }}>종류</th>
            <th scope="col" style={{ ...thStyle, width: "26%" }}>핵심 요약</th>
            <th scope="col" style={thStyle}>원문 미리보기</th>
          </tr>
        </thead>
        <tbody>
          {events.length === 0 ? (
            <tr>
              <td
                colSpan={5}
                style={{ ...tdStyle, textAlign: "center", color: "#6b7280", padding: "24px 12px" }}
              >
                조건에 맞는 이벤트가 없습니다.
              </td>
            </tr>
          ) : (
            events.map((ev) => {
              const isSelected = selectedRecordId === ev.record.record_id;
              const isHighlighted =
                highlightedRecordId !== null &&
                highlightedRecordId === ev.record.record_id;
              const isLog = ev.record.source === "log";
              const summary = summarizeRecord(ev.record);
              const rowClass = [
                "event-row",
                ev.isEvidence ? "is-evidence" : "",
                isSelected ? "is-selected" : "",
                isHighlighted ? "is-evidence-active" : "",
              ]
                .filter(Boolean)
                .join(" ");

              return (
                <tr
                  key={ev.record.record_id}
                  ref={(node) => {
                    if (node) {
                      rowRefs.current.set(ev.record.record_id, node);
                    } else {
                      rowRefs.current.delete(ev.record.record_id);
                    }
                  }}
                  className={rowClass}
                  tabIndex={0}
                  aria-selected={isSelected}
                  data-evidence={ev.isEvidence ? "true" : "false"}
                  data-highlighted={isHighlighted ? "true" : "false"}
                  onClick={() => onSelectRecord(ev.record)}
                  onKeyDown={(e) => handleRowKeyDown(e, ev.record)}
                  style={{
                    cursor: "pointer",
                    backgroundColor: isHighlighted
                      ? "var(--accent-surface)"
                      : isSelected
                        ? "#1c2129"
                        : "transparent",
                  }}
                >
                  <td
                    className="monospace"
                    title={ev.when ?? undefined}
                    style={{
                      ...tdStyle,
                      fontFamily: MONO_FONT,
                      color: "#9ca3af",
                      borderLeft: isHighlighted
                        ? "3px solid #f59e0b"
                        : ev.isEvidence
                          ? "2px solid #3b82f6"
                          : "2px solid transparent",
                    }}
                  >
                    {formatWhen(ev.when)}
                  </td>
                  <td style={tdStyle}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
                      <span style={badgeStyle}>
                        <span
                          aria-hidden="true"
                          style={{
                            ...dotStyle,
                            backgroundColor: isLog ? "#3b82f6" : "#22c55e",
                          }}
                        />
                        <span>{isLog ? "로그" : "패킷"}</span>
                      </span>
                      {ev.isEvidence && (
                        <span style={{ ...badgeStyle, borderColor: "#f59e0b" }}>
                          <span
                            aria-hidden="true"
                            style={{ ...dotStyle, backgroundColor: "#f59e0b" }}
                          />
                          <span>근거</span>
                        </span>
                      )}
                    </span>
                  </td>
                  <td style={tdStyle} title={ev.record.kind}>
                    {ev.record.kind || "-"}
                  </td>
                  <td
                    className={summary.mono ? "monospace" : undefined}
                    title={summary.text}
                    style={{
                      ...tdStyle,
                      fontFamily: summary.mono ? MONO_FONT : undefined,
                    }}
                  >
                    {summary.text}
                  </td>
                  <td
                    className="monospace"
                    title={ev.record.raw}
                    style={{
                      ...tdStyle,
                      fontFamily: MONO_FONT,
                      color: "#d1d5db",
                    }}
                  >
                    {ev.record.raw}
                  </td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}

export default EventTable;
