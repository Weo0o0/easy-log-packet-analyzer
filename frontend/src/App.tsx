import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  analyzeScenario,
  dissectRecord,
  fetchScenarios,
  type DissectRequest,
} from "./api/client";
import Inspector from "./components/Inspector";
import LeftRail from "./components/LeftRail";
import MainView from "./components/MainView";
import TopBar from "./components/TopBar";
import type {
  AlertItem,
  AnalyzeResponse,
  DissectResponse,
  RecordItem,
  ScenarioItem,
  SegmentKind,
  UnifiedEvent,
} from "./types/api";

const DEFAULT_SCENARIO_ID = "ssh_repeated_fail";
const GUIDE_BANNER_TEXT =
  "예시 사건을 열어 두었어요. 표의 행을 눌러 해부하거나 다른 시나리오로 전환해 보세요.";

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

function buildDissectPayload(
  scenarioId: string | null,
  record: RecordItem,
): DissectRequest {
  if (scenarioId) {
    return { scenario_id: scenarioId, record_id: record.record_id };
  }
  return {
    record: {
      line_number: record.line_number,
      kind: record.kind,
      fields: record.fields,
      raw: record.raw,
    },
    source: record.source,
  };
}

function findInitialRecord(
  records: RecordItem[],
  alert: AlertItem | null,
): RecordItem | null {
  if (alert && alert.evidence.length > 0) {
    const firstEvidenceLine = alert.evidence[0];
    const matched = records.find(
      (record) => record.line_number === firstEvidenceLine,
    );
    if (matched) return matched;
  }
  return records[0] ?? null;
}

function buildUnifiedEvents(
  analysis: AnalyzeResponse | null,
  selectedAlert: AlertItem | null,
): UnifiedEvent[] {
  if (!analysis) return [];

  const timelineMap = new Map<string, string | null>();
  for (const point of analysis.timeline) {
    timelineMap.set(`${point.source}:${point.number}`, point.when);
  }

  const evidenceSet = new Set<number>(selectedAlert?.evidence ?? []);

  const indexed = analysis.records.map((record, index) => {
    const key = `${record.source}:${record.line_number}`;
    const when = timelineMap.get(key) ?? null;
    const parsed = when ? Date.parse(when) : Number.NaN;
    const timestampMs = Number.isFinite(parsed) ? parsed : null;

    return {
      index,
      event: {
        record,
        when,
        timestampMs,
        isEvidence: evidenceSet.has(record.line_number),
      } satisfies UnifiedEvent,
    };
  });

  indexed.sort((a, b) => {
    const aMs = a.event.timestampMs;
    const bMs = b.event.timestampMs;
    if (aMs !== null && bMs !== null) {
      return aMs !== bMs ? aMs - bMs : a.index - b.index;
    }
    if (aMs !== null) return -1;
    if (bMs !== null) return 1;
    return a.index - b.index;
  });

  return indexed.map((item) => item.event);
}

function matchesFilterToken(event: UnifiedEvent, rawToken: string): boolean {
  const token = rawToken.trim().toLowerCase();
  if (!token) return true;

  const { record, when } = event;
  const separatorIndex = token.search(/[:=]/);
  if (separatorIndex > 0) {
    const fieldKey = token.slice(0, separatorIndex).trim();
    const fieldVal = token.slice(separatorIndex + 1).trim();
    if (fieldVal) {
      if (fieldKey === "source") {
        return record.source.toLowerCase().includes(fieldVal);
      }
      if (fieldKey === "kind") {
        return record.kind.toLowerCase().includes(fieldVal);
      }
      const direct = record.fields[fieldKey];
      if (typeof direct === "string") {
        return direct.toLowerCase().includes(fieldVal);
      }
    }
  }

  const sourceLabel = record.source === "log" ? "로그" : "패킷";
  if (
    record.raw.toLowerCase().includes(token) ||
    record.kind.toLowerCase().includes(token) ||
    record.record_id.toLowerCase().includes(token) ||
    record.source.toLowerCase().includes(token) ||
    sourceLabel.includes(token) ||
    (when !== null && when.toLowerCase().includes(token))
  ) {
    return true;
  }

  for (const [key, value] of Object.entries(record.fields)) {
    if (
      value !== null &&
      (value.toLowerCase().includes(token) ||
        `${key}:${value}`.toLowerCase().includes(token) ||
        `${key}=${value}`.toLowerCase().includes(token))
    ) {
      return true;
    }
  }

  return false;
}

export function App() {
  const [scenarios, setScenarios] = useState<ScenarioItem[]>([]);
  const [currentScenarioId, setCurrentScenarioId] =
    useState<string>(DEFAULT_SCENARIO_ID);
  const [analysis, setAnalysis] = useState<AnalyzeResponse | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState<boolean>(true);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);
  const [selectedRecord, setSelectedRecord] = useState<RecordItem | null>(null);
  const [dissect, setDissect] = useState<DissectResponse | null>(null);
  const [dissectLoading, setDissectLoading] = useState<boolean>(false);
  const [dissectError, setDissectError] = useState<string | null>(null);

  const [segment, setSegment] = useState<SegmentKind>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [activeChips, setActiveChips] = useState<string[]>([]);
  const [railCollapsed, setRailCollapsed] = useState<boolean>(false);
  const [bannerVisible, setBannerVisible] = useState<boolean>(true);

  const analyzeAbortRef = useRef<AbortController | null>(null);
  const dissectAbortRef = useRef<AbortController | null>(null);

  const loadDissect = useCallback(
    async (record: RecordItem, scenarioId: string | null) => {
      dissectAbortRef.current?.abort();
      const controller = new AbortController();
      dissectAbortRef.current = controller;

      setDissectLoading(true);
      setDissectError(null);
      try {
        const result = await dissectRecord(
          buildDissectPayload(scenarioId, record),
          controller.signal,
        );
        if (!controller.signal.aborted) {
          setDissect(result);
        }
      } catch (error) {
        if (controller.signal.aborted || isAbortError(error)) return;
        setDissect(null);
        setDissectError(
          error instanceof Error
            ? error.message
            : "기록을 해부하는 중 오류가 발생했습니다.",
        );
      } finally {
        if (!controller.signal.aborted) {
          setDissectLoading(false);
        }
      }
    },
    [],
  );

  const loadScenario = useCallback(
    async (scenarioId: string) => {
      analyzeAbortRef.current?.abort();
      dissectAbortRef.current?.abort();
      const controller = new AbortController();
      analyzeAbortRef.current = controller;

      setCurrentScenarioId(scenarioId);
      setAnalysisLoading(true);
      setAnalysisError(null);
      setSegment("all");
      setSearchQuery("");
      setActiveChips([]);
      setSelectedAlert(null);
      setSelectedRecord(null);
      setDissect(null);
      setDissectError(null);
      setDissectLoading(false);

      try {
        const data = await analyzeScenario(scenarioId, controller.signal);
        if (controller.signal.aborted) return;

        setAnalysis(data);
        const firstAlert = data.alerts[0] ?? null;
        const initialRecord = findInitialRecord(data.records, firstAlert);
        setSelectedAlert(firstAlert);
        setSelectedRecord(initialRecord);

        if (initialRecord) {
          void loadDissect(initialRecord, data.scenario_id ?? scenarioId);
        }
      } catch (error) {
        if (controller.signal.aborted || isAbortError(error)) return;
        setAnalysis(null);
        setAnalysisError(
          error instanceof Error
            ? error.message
            : "시나리오를 분석하는 중 오류가 발생했습니다.",
        );
      } finally {
        if (!controller.signal.aborted) {
          setAnalysisLoading(false);
        }
      }
    },
    [loadDissect],
  );

  useEffect(() => {
    const scenariosController = new AbortController();

    fetchScenarios(scenariosController.signal)
      .then((items) => {
        if (!scenariosController.signal.aborted) {
          setScenarios(items);
        }
      })
      .catch((error) => {
        if (scenariosController.signal.aborted || isAbortError(error)) return;
        setAnalysisError((prev) =>
          prev ??
          (error instanceof Error
            ? error.message
            : "시나리오 목록을 불러오지 못했습니다."),
        );
      });

    void loadScenario(DEFAULT_SCENARIO_ID);

    return () => {
      scenariosController.abort();
      analyzeAbortRef.current?.abort();
      dissectAbortRef.current?.abort();
    };
  }, [loadScenario]);

  const handleSelectRecord = useCallback(
    (record: RecordItem) => {
      setSelectedRecord(record);
      void loadDissect(record, analysis?.scenario_id ?? currentScenarioId);
    },
    [analysis?.scenario_id, currentScenarioId, loadDissect],
  );

  const handleSelectAlert = useCallback(
    (alert: AlertItem) => {
      setSelectedAlert(alert);
      if (!analysis) return;
      const targetRecord = findInitialRecord(analysis.records, alert);
      if (targetRecord) {
        setSelectedRecord(targetRecord);
        void loadDissect(targetRecord, analysis.scenario_id ?? currentScenarioId);
      }
    },
    [analysis, currentScenarioId, loadDissect],
  );

  const handleRemoveChip = useCallback((chip: string) => {
    setActiveChips((prev) => prev.filter((item) => item !== chip));
  }, []);

  const unifiedEvents = useMemo(
    () => buildUnifiedEvents(analysis, selectedAlert),
    [analysis, selectedAlert],
  );

  const filteredEvents = useMemo(() => {
    const query = searchQuery.trim();
    if (!query && activeChips.length === 0) {
      return unifiedEvents;
    }
    return unifiedEvents.filter((event) => {
      if (query && !matchesFilterToken(event, query)) {
        return false;
      }
      return activeChips.every((chip) => matchesFilterToken(event, chip));
    });
  }, [unifiedEvents, searchQuery, activeChips]);

  return (
    <div className="app-shell">
      <TopBar
        scenarios={scenarios}
        currentScenarioId={currentScenarioId}
        loading={analysisLoading}
        onScenarioChange={(id) => void loadScenario(id)}
      />

      {bannerVisible && (
        <div className="guide-banner" role="status">
          <p className="guide-banner__text">{GUIDE_BANNER_TEXT}</p>
          <button
            type="button"
            className="guide-banner__close"
            aria-label="안내 배너 닫기"
            onClick={() => setBannerVisible(false)}
          >
            닫기
          </button>
        </div>
      )}

      {analysisError && (
        <div className="error-banner" role="alert">
          <p className="error-banner__msg">
            <span className="status-dot status-dot--danger" aria-hidden="true" />
            <span>{analysisError}</span>
          </p>
          <button
            type="button"
            className="error-banner__retry"
            onClick={() => void loadScenario(currentScenarioId)}
          >
            다시 시도
          </button>
        </div>
      )}

      <div className="console-body">
        <LeftRail
          alerts={analysis?.alerts ?? []}
          selectedAlertId={selectedAlert?.alert_id ?? null}
          onSelectAlert={handleSelectAlert}
          scenarios={scenarios}
          currentScenarioId={currentScenarioId}
          onSelectScenario={(id) => void loadScenario(id)}
          collapsed={railCollapsed}
          onToggleCollapse={() => setRailCollapsed((prev) => !prev)}
        />

        <main className="main-pane" aria-label="이벤트 작업 공간">
          {analysisLoading && !analysis ? (
            <div className="main-pane__loading" role="status">
              예시 사건을 분석하는 중입니다...
            </div>
          ) : (
            <MainView
              events={filteredEvents}
              conversations={analysis?.conversations ?? []}
              segment={segment}
              onSegmentChange={setSegment}
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
              activeChips={activeChips}
              onRemoveChip={handleRemoveChip}
              selectedRecordId={selectedRecord?.record_id ?? null}
              onSelectRecord={handleSelectRecord}
              selectedAlert={selectedAlert}
            />
          )}
        </main>

        <aside className="inspector-pane" aria-label="선택한 기록 해부">
          <Inspector
            selectedRecord={selectedRecord}
            dissect={dissect}
            loading={dissectLoading}
            error={dissectError}
          />
        </aside>
      </div>
    </div>
  );
}

export default App;
