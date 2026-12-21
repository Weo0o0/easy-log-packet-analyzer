import { useEffect, useMemo, useState } from "react";
import type { CSSProperties } from "react";
import type {
  ConversationItem,
  MainViewProps,
  SegmentKind,
  UnifiedEvent,
} from "../types/api";
import { EventTable } from "./EventTable";
import { trafficView } from "../utils/traffic";
import { EvidenceGroupList } from "./EvidenceGroupList";
import { EvidenceNavBar } from "./EvidenceNavBar";
import { FlowView } from "./FlowView";
import { Heatmap, type HeatmapFilter } from "./Heatmap";
import { RelationGraph } from "./RelationGraph";
import { SequenceDiagram } from "./SequenceDiagram";
import { TimelineBar, buildTimelineBuckets } from "./TimelineBar";
import { VisualPanel } from "./VisualPanel";
import {
  eventInRelationEdge,
  eventInRelationNode,
  type RelationEdge,
  type RelationNode,
} from "../utils/visualGraphs";

const MONO_FONT = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

const SEGMENTS: ReadonlyArray<{ id: SegmentKind; label: string }> = [
  { id: "all", label: "전체" },
  { id: "log", label: "로그" },
  { id: "packet", label: "패킷" },
  { id: "conversation", label: "대화" },
];

function matchesEvent(ev: UnifiedEvent, needle: string): boolean {
  if (!needle) return true;
  const { record, when } = ev;
  const sourceLabel = record.source === "log" ? "로그" : "패킷";
  if (
    record.raw.toLowerCase().includes(needle) ||
    record.kind.toLowerCase().includes(needle) ||
    record.source.toLowerCase().includes(needle) ||
    record.record_id.toLowerCase().includes(needle) ||
    sourceLabel.includes(needle) ||
    `source:${record.source}`.toLowerCase().includes(needle) ||
    `kind:${record.kind}`.toLowerCase().includes(needle) ||
    (when !== null && when.toLowerCase().includes(needle))
  ) {
    return true;
  }
  for (const [key, value] of Object.entries(record.fields)) {
    if (!value) continue;
    const lowerKey = key.toLowerCase();
    const lowerVal = value.toLowerCase();
    if (
      lowerVal.includes(needle) ||
      `${lowerKey}=${lowerVal}`.includes(needle) ||
      `${lowerKey}:${lowerVal}`.includes(needle)
    ) {
      return true;
    }
  }
  return false;
}

function matchesConversation(conv: ConversationItem, needle: string): boolean {
  if (!needle) return true;
  return (
    conv.protocol.toLowerCase().includes(needle) ||
    conv.service.toLowerCase().includes(needle) ||
    conv.a.toLowerCase().includes(needle) ||
    conv.b.toLowerCase().includes(needle) ||
    conv.state.toLowerCase().includes(needle) ||
    conv.history.toLowerCase().includes(needle) ||
    conv.uid.toLowerCase().includes(needle)
  );
}

const rootStyle: CSSProperties = {
  flex: 1,
  minWidth: 0,
  height: "100%",
  minHeight: 0,
  display: "flex",
  flexDirection: "column",
  gap: "8px",
  overflow: "hidden",
  color: "#e5e7eb",
  wordBreak: "keep-all",
};

const toolbarStyle: CSSProperties = {
  flexShrink: 0,
  display: "flex",
  alignItems: "center",
  gap: "8px",
  flexWrap: "wrap",
  padding: "8px 10px",
  backgroundColor: "#161a20",
  border: "1px solid #2a303a",
  borderRadius: "6px",
};

const searchInputStyle: CSSProperties = {
  flex: "1 1 200px",
  minWidth: "160px",
  height: "30px",
  padding: "0 10px",
  fontSize: "12px",
  color: "#e5e7eb",
  backgroundColor: "#0f1115",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  boxSizing: "border-box",
};

const chipsWrapStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "6px",
  flexWrap: "wrap",
};

const segmentGroupStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: "2px",
  padding: "2px",
  backgroundColor: "#0f1115",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  flexShrink: 0,
};

const summaryStripStyle: CSSProperties = {
  flexShrink: 0,
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
  padding: "0 2px",
  fontSize: "11px",
  color: "#9ca3af",
};

function srcOf(ev: UnifiedEvent): string {
  return trafficView(ev.record).srcIp;
}
function dstOf(ev: UnifiedEvent): string {
  return trafficView(ev.record).dstLabel;
}

export function MainView({
  events,
  conversations,
  segment,
  onSegmentChange,
  searchQuery,
  onSearchChange,
  activeChips,
  onRemoveChip,
  selectedRecordId,
  onSelectRecord,
  selectedAlert,
  evidenceSteps = [],
  evidenceIndex = 0,
  evidenceLoading = false,
  onEvidencePrev,
  onEvidenceNext,
  onEvidenceJump,
  highlightedRecordId = null,
  scrollRequestKey = 0,
  glossary = {},
  timeZone,
}: MainViewProps) {
  const [selectedBucketIndex, setSelectedBucketIndex] = useState<number | null>(null);
  const [heatmapFilter, setHeatmapFilter] = useState<HeatmapFilter | null>(null);
  const [relationFilter, setRelationFilter] = useState<{
    key: string;
    node?: RelationNode;
    edge?: RelationEdge;
  } | null>(null);

  useEffect(() => {
    setSelectedBucketIndex(null);
    setHeatmapFilter(null);
    setRelationFilter(null);
  }, [segment, searchQuery]);

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const segmentFilteredEvents = useMemo(() => {
    const bySegment =
      segment === "log"
        ? events.filter((ev) => ev.record.source === "log")
        : segment === "packet"
          ? events.filter((ev) => ev.record.source === "packet")
          : events;

    if (!normalizedQuery) return bySegment;
    return bySegment.filter((ev) => matchesEvent(ev, normalizedQuery));
  }, [events, segment, normalizedQuery]);

  const buckets = useMemo(
    () => buildTimelineBuckets(segmentFilteredEvents),
    [segmentFilteredEvents],
  );

  const effectiveBucketIndex =
    selectedBucketIndex !== null &&
    selectedBucketIndex >= 0 &&
    selectedBucketIndex < buckets.length &&
    buckets[selectedBucketIndex].count > 0
      ? selectedBucketIndex
      : null;

  const bucketFilteredEvents = useMemo(() => {
    if (effectiveBucketIndex === null) return segmentFilteredEvents;
    return buckets[effectiveBucketIndex].events;
  }, [buckets, effectiveBucketIndex, segmentFilteredEvents]);

  const visibleEvents = useMemo(() => {
    let result = bucketFilteredEvents;
    if (heatmapFilter) {
      result = result.filter(
        (ev) => srcOf(ev) === heatmapFilter.srcIp && dstOf(ev) === heatmapFilter.dstLabel,
      );
    }
    if (relationFilter?.node) {
      result = result.filter((ev) => eventInRelationNode(ev, relationFilter.node!, segmentFilteredEvents));
    } else if (relationFilter?.edge) {
      result = result.filter((ev) => eventInRelationEdge(ev, relationFilter.edge!, segmentFilteredEvents));
    }
    return result;
  }, [bucketFilteredEvents, heatmapFilter, relationFilter]);

  const visibleConversations = useMemo(() => {
    const chipTokens = activeChips
      .filter((chip) => !chip.startsWith("±"))
      .map((chip) => {
        const sep = chip.search(/[:=]/);
        return (sep > 0 ? chip.slice(sep + 1) : chip).trim().toLowerCase();
      })
      .filter(Boolean);

    if (!normalizedQuery && chipTokens.length === 0) return conversations;
    return conversations.filter((conv) => {
      if (normalizedQuery && !matchesConversation(conv, normalizedQuery)) {
        return false;
      }
      return chipTokens.every((token) => matchesConversation(conv, token));
    });
  }, [conversations, normalizedQuery, activeChips]);

  const displayedCount =
    segment === "conversation" ? visibleConversations.length : visibleEvents.length;

  const recordsByNumber = useMemo(() => {
    const map = new Map<number, UnifiedEvent["record"]>();
    for (const ev of events) map.set(ev.record.line_number, ev.record);
    return map;
  }, [events]);

  const selectedRecordForFlow =
    (selectedRecordId
      ? events.find((ev) => ev.record.record_id === selectedRecordId)?.record ?? null
      : null)
    ?? (evidenceSteps.length > 0 ? recordsByNumber.get(evidenceSteps[Math.max(0, Math.min(evidenceIndex, evidenceSteps.length - 1))].number) ?? null : null);

  return (
    <section className="main-view" aria-label="통합 이벤트 분석" style={rootStyle}>
      <div className="main-toolbar" style={toolbarStyle}>
        <input
          type="search"
          className="search-input"
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="IP, 계정, 키워드 검색..."
          aria-label="이벤트 검색"
          style={searchInputStyle}
        />

        {activeChips.length > 0 && (
          <div className="active-chips" aria-label="활성 필터" style={chipsWrapStyle}>
            {activeChips.map((chip) => (
              <button
                key={chip}
                type="button"
                className="filter-chip monospace"
                onClick={() => onRemoveChip(chip)}
                aria-label={`필터 ${chip} 제거`}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  height: "26px",
                  padding: "0 8px",
                  fontSize: "11px",
                  fontFamily: MONO_FONT,
                  color: "#e5e7eb",
                  backgroundColor: "#1c2129",
                  border: "1px solid #3b82f6",
                  borderRadius: "6px",
                  cursor: "pointer",
                }}
              >
                <span>{chip}</span>
                <span aria-hidden="true" style={{ color: "#9ca3af" }}>
                  x
                </span>
              </button>
            ))}
          </div>
        )}

        <div role="group" aria-label="이벤트 구분" style={segmentGroupStyle}>
          {SEGMENTS.map((item) => {
            const isActive = segment === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`segment-btn${isActive ? " is-active" : ""}`}
                aria-pressed={isActive}
                onClick={() => onSegmentChange(item.id)}
                style={{
                  height: "26px",
                  padding: "0 10px",
                  fontSize: "12px",
                  fontWeight: isActive ? 600 : 400,
                  color: isActive ? "#ffffff" : "#9ca3af",
                  backgroundColor: isActive ? "#3b82f6" : "transparent",
                  border: "1px solid transparent",
                  borderRadius: "4px",
                  cursor: "pointer",
                }}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      <TimelineBar
        events={segmentFilteredEvents}
        selectedBucketIndex={effectiveBucketIndex}
        onSelectBucket={setSelectedBucketIndex}
        timeZone={timeZone}
        alerts={selectedAlert ? [selectedAlert] : []}
      />

      <VisualPanel
        relation={
          <RelationGraph
            events={segmentFilteredEvents}
            alerts={selectedAlert ? [selectedAlert] : []}
            selectedKey={relationFilter?.key ?? null}
            onSelect={setRelationFilter}
          />
        }
        heatmap={
          <Heatmap
            events={bucketFilteredEvents}
            timeZone={timeZone}
            filter={heatmapFilter}
            onFilterChange={setHeatmapFilter}
          />
        }
        sequence={
          <SequenceDiagram
            events={segmentFilteredEvents}
            alerts={selectedAlert ? [selectedAlert] : []}
            selectedAlert={selectedAlert}
            selectedRecordId={selectedRecordId}
            timeZone={timeZone}
          />
        }
      />

      <div style={summaryStripStyle}>
        <span>
          {segment === "conversation"
            ? `대화 ${displayedCount}건`
            : `이벤트 ${displayedCount}건`}
        </span>
        {selectedAlert && (
          <span
            style={{
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
              color: "#9ca3af",
            }}
          >
            근거 강조: {selectedAlert.msg} ({selectedAlert.evidence.length}건)
          </span>
        )}
      </div>

      {selectedAlert && (
        <div style={{ display: "flex", flexDirection: "column", gap: "8px", flexShrink: 0 }}>
          <EvidenceNavBar
            alert={selectedAlert}
            steps={evidenceSteps}
            currentIndex={evidenceIndex}
            loading={evidenceLoading}
            onPrev={() => onEvidencePrev?.()}
            onNext={() => onEvidenceNext?.()}
            timeZone={timeZone}
          />
          <EvidenceGroupList
            steps={evidenceSteps}
            recordsByNumber={recordsByNumber}
            currentIndex={evidenceIndex}
            onSelectIndex={(idx) => onEvidenceJump?.(idx)}
            timeZone={timeZone}
          />
          <FlowView alert={selectedAlert} selectedRecord={selectedRecordForFlow} />
        </div>
      )}

      <EventTable
        events={visibleEvents}
        conversations={visibleConversations}
        segment={segment}
        selectedRecordId={selectedRecordId}
        onSelectRecord={onSelectRecord}
        highlightedRecordId={highlightedRecordId}
        scrollRequestKey={scrollRequestKey}
        glossary={glossary}
        timeZone={timeZone}
      />
    </section>
  );
}

export default MainView;
