import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  analyzeScenario,
  dissectRecord,
  exportCsv,
  exportNote,
  fetchAlertEvidence,
  fetchGlossary,
  fetchScenarios,
  type DissectRequest,
} from "./api/client";
import { formatClockInZone } from "./utils/time";
import GlossaryDrawer from "./components/GlossaryDrawer";
import Inspector from "./components/Inspector";
import LeftRail from "./components/LeftRail";
import MainView from "./components/MainView";
import TopBar, { UPLOADED_SCENARIO_VALUE } from "./components/TopBar";
import UploadModal from "./components/UploadModal";
import type {
  AlertItem,
  AnalyzeResponse,
  DissectResponse,
  EvidenceStep,
  GlossaryMap,
  QueryFilterCond,
  RecordItem,
  ScenarioItem,
  SegmentKind,
  TimeSettings,
  UnifiedEvent,
} from "./types/api";
import UnsupportedLogNotice from "./components/UnsupportedLogNotice";

export interface AppProps {
  onOpenGlossary?: () => void;
}

interface TimeWindowFilter {
  centerMs: number;
  windowSeconds: number;
  chipLabel: string;
}

const DEFAULT_SCENARIO_ID = "ssh_repeated_fail";
const DEFAULT_TIME_SETTINGS: TimeSettings = {
  log_tz: "Asia/Seoul",
  sshd_year: null,
  window_seconds: 5,
};
const GUIDE_BANNER_TEXT =
  "예시 사건을 열어 두었어요. 표의 행을 눌러 해부하거나 다른 시나리오로 전환해 보세요.";
const CSV_COLUMNS = ["time", "source", "kind", "src_ip", "summary", "raw"];
const MAX_VIEWED_TERMS = 64;

interface ExportFeedback {
  kind: "success" | "error";
  message: string;
}

function summarizeRecordText(record: RecordItem): string {
  const f = record.fields;
  const src = f.src ?? f.srcip ?? null;
  const dst = f.dst ?? null;
  const sport = f.sport ?? f.srcport ?? null;
  const dport = f.dport ?? null;

  if (src && dst) {
    const left = sport ? `${src}:${sport}` : src;
    const right = dport ? `${dst}:${dport}` : dst;
    const extra = f.flags ? ` [${f.flags}]` : "";
    return `${left} -> ${right}${extra}`;
  }
  if (src && f.method && f.path) {
    const status = f.status ? ` (${f.status})` : "";
    return `${src} ${f.method} ${f.path}${status}`;
  }
  if (src && f.user) {
    const endpoint = sport ? `${src}:${sport}` : src;
    return `${f.user} @ ${endpoint}`;
  }
  if (src) {
    return sport ? `${src}:${sport}` : src;
  }
  if (f.user) return `계정 ${f.user}`;
  if (f.summary) return f.summary;
  if (f.message) return f.message;
  return "-";
}

function safeExportStem(raw: string | null): string {
  const cleaned = (raw ?? "upload")
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || "upload";
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  try {
    anchor.click();
  } finally {
    anchor.remove();
    URL.revokeObjectURL(url);
  }
}

function formatUploadedLabel(data: AnalyzeResponse): string {
  const names = [data.log_name, data.packet_name].filter(
    (name): name is string => Boolean(name && name.trim()),
  );
  return names.length > 0 ? `업로드: ${names.join(" + ")}` : "업로드 파일";
}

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

function findRecordForEvidenceNumber(
  records: RecordItem[],
  lineNumber: number,
  alert: AlertItem | null,
): RecordItem | null {
  const preferPacket = alert?.rule_id === "R-002";
  if (preferPacket) {
    const packetMatch = records.find(
      (record) => record.source === "packet" && record.line_number === lineNumber,
    );
    if (packetMatch) return packetMatch;
  } else {
    const logMatch = records.find(
      (record) => record.source === "log" && record.line_number === lineNumber,
    );
    if (logMatch) return logMatch;
  }
  return records.find((record) => record.line_number === lineNumber) ?? null;
}

function findInitialRecord(
  records: RecordItem[],
  alert: AlertItem | null,
): RecordItem | null {
  if (alert && alert.evidence.length > 0) {
    const matched = findRecordForEvidenceNumber(records, alert.evidence[0], alert);
    if (matched) return matched;
  }
  return records[0] ?? null;
}

function buildFallbackEvidenceSteps(
  alert: AlertItem,
  records: RecordItem[],
  timeline: AnalyzeResponse["timeline"] = [],
): EvidenceStep[] {
  const total = alert.evidence.length;
  const whenByKey = new Map<string, string | null>();
  for (const p of timeline) whenByKey.set(`${p.source}:${p.number}`, p.when);
  return alert.evidence.map((num, idx) => {
    const rec = findRecordForEvidenceNumber(records, num, alert);
    const when = rec ? (whenByKey.get(`${rec.source}:${rec.line_number}`) ?? null) : null;
    return {
      index: idx + 1,
      total,
      when,
      when_text: when ? when : "시각 정보 없음",
      number: num,
      summary: rec ? `#${num} ${rec.raw}` : `#${num}`,
      explanation: `${idx + 1}번째 근거(${total}개 중)`,
      related_packets: [],
      chain: [],
    };
  });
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

function matchesFilterToken(
  event: UnifiedEvent,
  rawToken: string,
  timeWindowFilter: TimeWindowFilter | null,
): boolean {
  if (timeWindowFilter && rawToken === timeWindowFilter.chipLabel) {
    return (
      event.timestampMs !== null &&
      Math.abs(event.timestampMs - timeWindowFilter.centerMs) <=
        timeWindowFilter.windowSeconds * 1000
    );
  }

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
      if (fieldKey === "srcip" || fieldKey === "src") {
        const srcip = record.fields.srcip?.toLowerCase();
        const src = record.fields.src?.toLowerCase();
        return srcip === fieldVal || src === fieldVal;
      }
      if (fieldKey === "ip") {
        const srcip = record.fields.srcip?.toLowerCase();
        const src = record.fields.src?.toLowerCase();
        const dst = record.fields.dst?.toLowerCase();
        return srcip === fieldVal || src === fieldVal || dst === fieldVal;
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

function formatClockLabel(when: string | null, ms: number, timeZone: string): string {
  if (when) {
    const parsed = Date.parse(when);
    if (Number.isFinite(parsed)) return formatClockInZone(parsed, timeZone);
    const match = /T(\d{2}:\d{2}:\d{2})/.exec(when);
    if (match) return match[1];
  }
  return formatClockInZone(ms, timeZone);
}


function endpointIp(endpoint: string): string {
  const ep = endpoint.trim();
  if (!ep) return "";
  if (ep.startsWith("[") && ep.includes("]:")) return ep.slice(1, ep.indexOf("]:"));
  const i = ep.lastIndexOf(":");
  if (i > 0 && ep.indexOf(":") === i) return ep.slice(0, i);
  return ep;
}

function isIpChip(chip: string): boolean {
  return /^(srcip|src|ip):/i.test(chip);
}

function buildQueryFilters(
  activeChips: string[],
  selectedRecord: RecordItem | null,
): QueryFilterCond[] {
  const result: QueryFilterCond[] = [];
  for (const chip of activeChips) {
    const trimmed = chip.trim();
    if (!trimmed || trimmed.startsWith("±")) continue;
    const sep = trimmed.search(/[:=]/);
    if (sep <= 0) continue;
    const rawField = trimmed.slice(0, sep).trim().toLowerCase();
    const value = trimmed.slice(sep + 1).trim();
    if (!rawField || !value) continue;
    let field = rawField;
    if (rawField === "ip") {
      field = selectedRecord?.source === "log" ? "srcip" : "src";
    } else if (
      rawField === "sport" ||
      rawField === "dport" ||
      rawField === "srcport"
    ) {
      field = "port";
    }
    result.push({ field, op: "==", value });
  }
  return result;
}

export function App({ onOpenGlossary }: AppProps = {}) {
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
  const [timeWindowFilter, setTimeWindowFilter] =
    useState<TimeWindowFilter | null>(null);
  const [railCollapsed, setRailCollapsed] = useState<boolean>(false);
  const [bannerVisible, setBannerVisible] = useState<boolean>(true);

  const [timeSettings, setTimeSettings] =
    useState<TimeSettings>(DEFAULT_TIME_SETTINGS);
  const [tutorEnabled, setTutorEnabled] = useState<boolean>(true);
  const [evidenceSteps, setEvidenceSteps] = useState<EvidenceStep[]>([]);
  const [evidenceIndex, setEvidenceIndex] = useState<number>(0);
  const [evidenceLoading, setEvidenceLoading] = useState<boolean>(false);
  const [highlightedRecordId, setHighlightedRecordId] = useState<string | null>(
    null,
  );
  const [scrollRequestKey, setScrollRequestKey] = useState<number>(0);
  const [pivotFeedback, setPivotFeedback] = useState<string | null>(null);

  const [glossary, setGlossary] = useState<GlossaryMap>({});
  const [glossaryLoading, setGlossaryLoading] = useState<boolean>(true);
  const [glossaryError, setGlossaryError] = useState<string | null>(null);
  const [glossaryOpen, setGlossaryOpen] = useState<boolean>(false);
  const [viewedTerms, setViewedTerms] = useState<string[]>([]);

  const [uploadOpen, setUploadOpen] = useState<boolean>(false);
  const [isUploadedSource, setIsUploadedSource] = useState<boolean>(false);
  const [uploadedLabel, setUploadedLabel] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState<boolean>(false);
  const [exportFeedback, setExportFeedback] = useState<ExportFeedback | null>(
    null,
  );

  const analyzeAbortRef = useRef<AbortController | null>(null);
  const dissectAbortRef = useRef<AbortController | null>(null);
  const evidenceAbortRef = useRef<AbortController | null>(null);
  const exportAbortRef = useRef<AbortController | null>(null);
  const timeSettingsRef = useRef<TimeSettings>(DEFAULT_TIME_SETTINGS);
  const timeSettingsDirtyRef = useRef<boolean>(false);

  const activeScenarioId = isUploadedSource
    ? null
    : (analysis?.scenario_id ?? currentScenarioId);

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

  const loadEvidenceForAlert = useCallback(
    async (
      alert: AlertItem | null,
      scenarioId: string | null,
      records: RecordItem[],
      currentRecordId: string | null,
      timeline: AnalyzeResponse["timeline"] = [],
    ) => {
      evidenceAbortRef.current?.abort();

      if (!alert) {
        setEvidenceSteps([]);
        setEvidenceIndex(0);
        setEvidenceLoading(false);
        return;
      }

      const fallbackSteps = buildFallbackEvidenceSteps(alert, records, timeline);
      setEvidenceSteps(fallbackSteps);
      setEvidenceIndex(0);

      if (!scenarioId) {
        setEvidenceLoading(false);
        return;
      }

      const controller = new AbortController();
      evidenceAbortRef.current = controller;
      setEvidenceLoading(true);

      try {
        const response = await fetchAlertEvidence(
          alert.alert_id,
          scenarioId,
          controller.signal,
        );
        if (controller.signal.aborted) return;

        const validSteps = response.steps.filter((step) => step.number > 0);
        const resolved = validSteps.length > 0 ? validSteps : fallbackSteps;
        setEvidenceSteps(resolved);
        setEvidenceIndex(0);

        if (resolved.length > 0) {
          const firstTarget = findRecordForEvidenceNumber(
            records,
            resolved[0].number,
            alert,
          );
          if (firstTarget && firstTarget.record_id !== currentRecordId) {
            setSelectedRecord(firstTarget);
            setHighlightedRecordId(firstTarget.record_id);
            setScrollRequestKey((prev) => prev + 1);
            void loadDissect(firstTarget, scenarioId);
          }
        }
      } catch (error) {
        if (controller.signal.aborted || isAbortError(error)) return;
        // Fallback to alert.evidence already set above without breaking UI.
      } finally {
        if (!controller.signal.aborted) {
          setEvidenceLoading(false);
        }
      }
    },
    [loadDissect],
  );

  const loadScenario = useCallback(
    async (scenarioId: string, overrideSettings?: TimeSettings) => {
      analyzeAbortRef.current?.abort();
      dissectAbortRef.current?.abort();
      evidenceAbortRef.current?.abort();
      const controller = new AbortController();
      analyzeAbortRef.current = controller;

      setIsUploadedSource(false);
      setUploadedLabel(null);
      setCurrentScenarioId(scenarioId);
      setAnalysisLoading(true);
      setAnalysisError(null);
      setExportFeedback(null);
      setSegment("all");
      setSearchQuery("");
      setActiveChips([]);
      setTimeWindowFilter(null);
      setSelectedAlert(null);
      setSelectedRecord(null);
      setDissect(null);
      setDissectError(null);
      setDissectLoading(false);
      setEvidenceSteps([]);
      setEvidenceIndex(0);
      setEvidenceLoading(false);
      setHighlightedRecordId(null);
      setPivotFeedback(null);

      const querySettings =
        overrideSettings ??
        (timeSettingsDirtyRef.current ? timeSettingsRef.current : undefined);

      try {
        const data = await analyzeScenario(
          scenarioId,
          controller.signal,
          querySettings,
        );
        if (controller.signal.aborted) return;

        setAnalysis(data);
        const firstAlert = data.alerts[0] ?? null;
        const initialRecord = findInitialRecord(data.records, firstAlert);
        setSelectedAlert(firstAlert);
        setSelectedRecord(initialRecord);
        setHighlightedRecordId(initialRecord?.record_id ?? null);

        const resolvedScenarioId = data.scenario_id ?? scenarioId;
        if (initialRecord) {
          void loadDissect(initialRecord, resolvedScenarioId);
        }
        void loadEvidenceForAlert(
          firstAlert,
          resolvedScenarioId,
          data.records,
          initialRecord?.record_id ?? null,
          data.timeline,
        );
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
    [loadDissect, loadEvidenceForAlert],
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
      evidenceAbortRef.current?.abort();
      exportAbortRef.current?.abort();
    };
  }, [loadScenario]);

  useEffect(() => {
    const controller = new AbortController();
    setGlossaryLoading(true);
    setGlossaryError(null);

    fetchGlossary(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          setGlossary(data);
        }
      })
      .catch((error) => {
        if (controller.signal.aborted || isAbortError(error)) return;
        setGlossaryError(
          error instanceof Error
            ? error.message
            : "용어 사전을 불러오지 못했습니다.",
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setGlossaryLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, []);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented) return;
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setGlossaryOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, []);

  useEffect(() => {
    const handleGlossaryViewed = (event: Event) => {
      const term = (event as CustomEvent<unknown>).detail;
      if (typeof term !== "string" || !term.trim()) return;
      const clean = term.trim();
      setViewedTerms((prev) => {
        if (prev.includes(clean) || prev.length >= MAX_VIEWED_TERMS) {
          return prev;
        }
        return [...prev, clean];
      });
    };

    window.addEventListener("elpa:glossary-viewed", handleGlossaryViewed);
    return () => {
      window.removeEventListener("elpa:glossary-viewed", handleGlossaryViewed);
    };
  }, []);

  const handleOpenGlossary = useCallback(() => {
    setGlossaryOpen(true);
    onOpenGlossary?.();
  }, [onOpenGlossary]);

  const handleCloseGlossary = useCallback(() => {
    setGlossaryOpen(false);
  }, []);

  const handleSelectRecord = useCallback(
    (record: RecordItem) => {
      setSelectedRecord(record);
      setHighlightedRecordId(record.record_id);
      setPivotFeedback(null);
      const matchedStepIdx = evidenceSteps.findIndex(
        (step) => step.number === record.line_number,
      );
      if (matchedStepIdx >= 0) {
        setEvidenceIndex(matchedStepIdx);
      }
      void loadDissect(record, activeScenarioId);
    },
    [activeScenarioId, evidenceSteps, loadDissect],
  );

  const handleSelectAlert = useCallback(
    (alert: AlertItem) => {
      setSelectedAlert(alert);
      setPivotFeedback(null);
      if (!analysis) return;
      const targetRecord = findInitialRecord(analysis.records, alert);
      if (targetRecord) {
        if (
          segment === "conversation" ||
          (segment === "log" && targetRecord.source !== "log") ||
          (segment === "packet" && targetRecord.source !== "packet")
        ) {
          setSegment("all");
        }
        setSelectedRecord(targetRecord);
        setHighlightedRecordId(targetRecord.record_id);
        setScrollRequestKey((prev) => prev + 1);
        void loadDissect(targetRecord, activeScenarioId);
      }
      void loadEvidenceForAlert(
        alert,
        activeScenarioId,
        analysis.records,
        targetRecord?.record_id ?? null,
        analysis.timeline,
      );
    },
    [activeScenarioId, analysis, loadDissect, loadEvidenceForAlert, segment],
  );

  const unifiedEvents = useMemo(
    () => buildUnifiedEvents(analysis, selectedAlert),
    [analysis, selectedAlert],
  );

  const selectedEvent = useMemo(() => {
    if (!selectedRecord) return null;
    return (
      unifiedEvents.find(
        (ev) => ev.record.record_id === selectedRecord.record_id,
      ) ?? null
    );
  }, [unifiedEvents, selectedRecord]);

  const filteredEvents = useMemo(() => {
    const query = searchQuery.trim();
    if (!query && activeChips.length === 0) {
      return unifiedEvents;
    }
    return unifiedEvents.filter((event) => {
      if (query && !matchesFilterToken(event, query, timeWindowFilter)) {
        return false;
      }
      return activeChips.every((chip) =>
        matchesFilterToken(event, chip, timeWindowFilter),
      );
    });
  }, [unifiedEvents, searchQuery, activeChips, timeWindowFilter]);

  const jumpToEvidenceIndex = useCallback(
    (nextIndex: number) => {
      if (!analysis || evidenceSteps.length === 0) return;
      const clamped = Math.min(Math.max(nextIndex, 0), evidenceSteps.length - 1);
      const step = evidenceSteps[clamped];
      setEvidenceIndex(clamped);
      setPivotFeedback(null);

      const targetRecord = findRecordForEvidenceNumber(
        analysis.records,
        step.number,
        selectedAlert,
      );
      if (!targetRecord) return;

      if (
        segment === "conversation" ||
        (segment === "log" && targetRecord.source !== "log") ||
        (segment === "packet" && targetRecord.source !== "packet")
      ) {
        setSegment("all");
      }

      if (!filteredEvents.some((ev) => ev.record.record_id === targetRecord.record_id)) {
        setSearchQuery("");
        setActiveChips([]);
        setTimeWindowFilter(null);
      }

      setSelectedRecord(targetRecord);
      setHighlightedRecordId(targetRecord.record_id);
      setScrollRequestKey((prev) => prev + 1);
      void loadDissect(targetRecord, activeScenarioId);
    },
    [
      activeScenarioId,
      analysis,
      evidenceSteps,
      filteredEvents,
      loadDissect,
      segment,
      selectedAlert,
    ],
  );

  const handleEvidencePrev = useCallback(() => {
    jumpToEvidenceIndex(evidenceIndex - 1);
  }, [evidenceIndex, jumpToEvidenceIndex]);

  const handleEvidenceNext = useCallback(() => {
    jumpToEvidenceIndex(evidenceIndex + 1);
  }, [evidenceIndex, jumpToEvidenceIndex]);

  const handleRemoveChip = useCallback(
    (chip: string) => {
      setActiveChips((prev) => prev.filter((item) => item !== chip));
      if (timeWindowFilter && timeWindowFilter.chipLabel === chip) {
        setTimeWindowFilter(null);
      }
      setPivotFeedback(null);
    },
    [timeWindowFilter],
  );

  const handleApplyTimeSettings = useCallback(
    (next: TimeSettings) => {
      timeSettingsRef.current = next;
      timeSettingsDirtyRef.current = true;
      setTimeSettings(next);
      if (!isUploadedSource) {
        void loadScenario(currentScenarioId, next);
      }
    },
    [currentScenarioId, isUploadedSource, loadScenario],
  );

  const handlePivotIp = useCallback(
    (ip: string) => {
      const prefix = selectedRecord?.fields.srcip === ip ? "srcip" : "src";
      const chip = `${prefix}:${ip}`;
      setActiveChips((prev) => [...prev.filter((c) => !isIpChip(c)), chip]);
      if (segment === "conversation") {
        setSegment("all");
      }
      setPivotFeedback(`${ip} 기준 필터를 적용했습니다.`);
    },
    [selectedRecord, segment],
  );

  const handlePivotWindow = useCallback(
    (event: UnifiedEvent) => {
      if (event.timestampMs === null) return;
      const clock = formatClockLabel(event.when, event.timestampMs, timeSettings.log_tz);
      const chipLabel = `±${timeSettings.window_seconds}초 @ ${clock}`;
      setTimeWindowFilter({
        centerMs: event.timestampMs,
        windowSeconds: timeSettings.window_seconds,
        chipLabel,
      });
      setActiveChips((prev) => [
        ...prev.filter((c) => !c.startsWith("±")),
        chipLabel,
      ]);
      if (segment === "conversation") {
        setSegment("all");
      }
      setPivotFeedback(
        `선택 시각(${clock}) 기준 ±${timeSettings.window_seconds}초 범위를 적용했습니다.`,
      );
    },
    [segment, timeSettings.window_seconds, timeSettings.log_tz],
  );

  const handlePivotFollowup = useCallback(
    (record: RecordItem) => {
      const ip =
        record.fields.srcip ?? record.fields.src ?? selectedAlert?.track_value ?? null;
      if (!ip) return;

      const refEvent =
        unifiedEvents.find((ev) => ev.record.record_id === record.record_id) ??
        null;
      const refMs = refEvent?.timestampMs ?? null;
      const refLine = record.line_number;

      const isAfter = (ev: UnifiedEvent): boolean => {
        if (ev.record.record_id === record.record_id) return false;
        if (refMs !== null && ev.timestampMs !== null) {
          return (
            ev.timestampMs > refMs ||
            (ev.timestampMs === refMs && ev.record.line_number > refLine)
          );
        }
        return ev.record.line_number > refLine;
      };

      const sfConvs = (analysis?.conversations ?? []).filter(
        (conv) =>
          conv.state === "SF" &&
          (endpointIp(conv.a) === ip || endpointIp(conv.b) === ip),
      );
      const sfPacketNums = new Set<number>(
        sfConvs.flatMap((conv) => conv.packet_numbers),
      );
      const verdictEvidenceSet = new Set<number>(
        selectedAlert?.track_value === ip ? selectedAlert.verdict_evidence : [],
      );

      const directSuccesses: UnifiedEvent[] = [];
      const packetResponses: UnifiedEvent[] = [];

      for (const ev of unifiedEvents) {
        if (ev.record.record_id === record.record_id) continue;

        if (verdictEvidenceSet.has(ev.record.line_number)) {
          directSuccesses.push(ev);
          continue;
        }

        if (!isAfter(ev)) continue;

        if (ev.record.source === "log") {
          const sameIp = ev.record.fields.srcip === ip;
          const status = (ev.record.fields.status ?? "").trim();
          const isSuccessLog =
            ev.record.kind.includes("성공") ||
            /\bAccepted\b/i.test(ev.record.raw) ||
            /^2\d\d$/.test(status);
          if (sameIp && isSuccessLog) {
            directSuccesses.push(ev);
          }
          continue;
        }

        if (ev.record.source === "packet") {
          const isResponseToIp = ev.record.fields.dst === ip;
          const isSfPacket = sfPacketNums.has(ev.record.line_number);
          const isTcpAck =
            (ev.record.fields.src === ip || ev.record.fields.dst === ip) &&
            (ev.record.fields.flags ?? "").includes("A");
          if (isResponseToIp || isSfPacket || isTcpAck) {
            packetResponses.push(ev);
          }
        }
      }

      const matches = [...directSuccesses, ...packetResponses];
      if (matches.length > 0) {
        const target = matches[0];
        if (
          segment === "conversation" ||
          (segment === "log" && target.record.source !== "log") ||
          (segment === "packet" && target.record.source !== "packet")
        ) {
          setSegment("all");
        }

        const hiddenByFilters =
          (searchQuery.trim() !== "" &&
            !matchesFilterToken(target, searchQuery, timeWindowFilter)) ||
          activeChips.some(
            (chip) => !matchesFilterToken(target, chip, timeWindowFilter),
          );
        if (hiddenByFilters) {
          setSearchQuery("");
          setActiveChips([]);
          setTimeWindowFilter(null);
        }

        setSelectedRecord(target.record);
        setHighlightedRecordId(target.record.record_id);
        setScrollRequestKey((prev) => prev + 1);
        void loadDissect(target.record, activeScenarioId);
        setPivotFeedback(
          `후속 성공·응답 행(#${target.record.line_number})으로 이동했습니다 (총 ${matches.length}건).`,
        );
        return;
      }

      if (sfConvs.length > 0) {
        const chip = `${record.fields.srcip === ip ? "srcip" : "src"}:${ip}`;
        setActiveChips((prev) => [...prev.filter((c) => !isIpChip(c)), chip]);
        setSegment("conversation");
        setPivotFeedback(
          `${ip}의 연결 성립(SF) 대화 ${sfConvs.length}건을 표시합니다.`,
        );
        return;
      }

      const chip = `${record.fields.srcip === ip ? "srcip" : "src"}:${ip}`;
      setActiveChips((prev) => [...prev.filter((c) => !isIpChip(c)), chip]);
      if (segment === "conversation") {
        setSegment("all");
      }
      setPivotFeedback(
        `같은 IP(${ip})의 후속 성공·응답 기록이 확인되지 않았습니다.`,
      );
    },
    [
      activeChips,
      activeScenarioId,
      analysis,
      loadDissect,
      searchQuery,
      segment,
      selectedAlert,
      timeWindowFilter,
      unifiedEvents,
    ],
  );

  const handleUploaded = useCallback(
    (data: AnalyzeResponse) => {
      analyzeAbortRef.current?.abort();
      dissectAbortRef.current?.abort();
      evidenceAbortRef.current?.abort();

      setIsUploadedSource(true);
      setUploadedLabel(formatUploadedLabel(data));
      setCurrentScenarioId(UPLOADED_SCENARIO_VALUE);
      setAnalysis(data);
      setAnalysisLoading(false);
      setAnalysisError(null);
      setExportFeedback(null);
      setSegment("all");
      setSearchQuery("");
      setActiveChips([]);
      setTimeWindowFilter(null);
      setPivotFeedback(null);
      setDissect(null);
      setDissectError(null);
      setDissectLoading(false);

      const firstAlert = data.alerts[0] ?? null;
      const initialRecord = findInitialRecord(data.records, firstAlert);
      setSelectedAlert(firstAlert);
      setSelectedRecord(initialRecord);
      setHighlightedRecordId(initialRecord?.record_id ?? null);
      setScrollRequestKey((prev) => prev + 1);

      if (initialRecord) {
        void loadDissect(initialRecord, null);
      }
      void loadEvidenceForAlert(
        firstAlert,
        null,
        data.records,
        initialRecord?.record_id ?? null,
        data.timeline,
      );
    },
    [loadDissect, loadEvidenceForAlert],
  );

  const tableFilteredEvents = useMemo(() => {
    if (segment === "log") {
      return filteredEvents.filter((ev) => ev.record.source === "log");
    }
    if (segment === "packet") {
      return filteredEvents.filter((ev) => ev.record.source === "packet");
    }
    return filteredEvents;
  }, [filteredEvents, segment]);

  const activeFilterDescriptions = useMemo(() => {
    const items: string[] = [...activeChips];
    const trimmedQuery = searchQuery.trim();
    if (trimmedQuery) {
      items.push(`검색: ${trimmedQuery}`);
    }
    if (segment !== "all") {
      const label =
        segment === "log" ? "로그" : segment === "packet" ? "패킷" : "대화";
      items.push(`구분: ${label}`);
    }
    return items;
  }, [activeChips, searchQuery, segment]);

  const handleExportCsv = useCallback(async () => {
    if (!analysis) return;
    exportAbortRef.current?.abort();
    const controller = new AbortController();
    exportAbortRef.current = controller;

    setExportBusy(true);
    setExportFeedback(null);
    try {
      const rows = tableFilteredEvents.map((ev) => ({
        time: ev.when ?? "",
        source: ev.record.source,
        kind: ev.record.kind,
        src_ip: ev.record.fields.srcip ?? ev.record.fields.src ?? "",
        summary: summarizeRecordText(ev.record),
        raw: ev.record.raw,
      }));
      const source: "log" | "packet" | "conversation" =
        segment === "packet"
          ? "packet"
          : segment === "conversation"
            ? "conversation"
            : "log";

      const blob = await exportCsv(
        {
          scenario_id: activeScenarioId,
          source,
          columns: CSV_COLUMNS,
          rows,
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;

      triggerBlobDownload(
        blob,
        `elpa-events-${safeExportStem(activeScenarioId)}.csv`,
      );
      setExportFeedback({
        kind: "success",
        message: `현재 필터 결과 ${rows.length}건을 CSV로 내보냈습니다.`,
      });
    } catch (error) {
      if (controller.signal.aborted || isAbortError(error)) return;
      setExportFeedback({
        kind: "error",
        message:
          error instanceof Error
            ? error.message
            : "CSV 내보내기에 실패했습니다.",
      });
    } finally {
      if (!controller.signal.aborted) {
        setExportBusy(false);
      }
    }
  }, [activeScenarioId, analysis, segment, tableFilteredEvents]);

  const handleExportNote = useCallback(async () => {
    if (!analysis) return;
    exportAbortRef.current?.abort();
    const controller = new AbortController();
    exportAbortRef.current = controller;

    setExportBusy(true);
    setExportFeedback(null);
    try {
      const payload =
        !isUploadedSource && activeScenarioId
          ? {
              scenario_id: activeScenarioId,
              filters: activeFilterDescriptions,
              terms: viewedTerms,
            }
          : {
              scenario_id: null,
              file_names: [analysis.log_name, analysis.packet_name].filter(
                (name): name is string => Boolean(name),
              ),
              alerts: analysis.alerts.map((alert) => ({
                rule_id: alert.rule_id,
                track_value: alert.track_value,
                level: alert.level,
                category: alert.category,
                msg: alert.msg,
                evidence: alert.evidence,
                confidence: alert.confidence,
                confidence_reason: alert.confidence_reason,
              })),
              filters: activeFilterDescriptions,
              terms: viewedTerms,
            };

      const blob = await exportNote(payload, controller.signal);
      if (controller.signal.aborted) return;

      triggerBlobDownload(
        blob,
        `elpa-study-note-${safeExportStem(activeScenarioId)}.md`,
      );
      setExportFeedback({
        kind: "success",
        message: "공부 노트(Markdown)를 내보냈습니다.",
      });
    } catch (error) {
      if (controller.signal.aborted || isAbortError(error)) return;
      setExportFeedback({
        kind: "error",
        message:
          error instanceof Error
            ? error.message
            : "공부 노트 내보내기에 실패했습니다.",
      });
    } finally {
      if (!controller.signal.aborted) {
        setExportBusy(false);
      }
    }
  }, [
    activeFilterDescriptions,
    activeScenarioId,
    analysis,
    isUploadedSource,
    viewedTerms,
  ]);

  const queryFilters = useMemo(
    () => buildQueryFilters(activeChips, selectedRecord),
    [activeChips, selectedRecord],
  );

  const queryFilename = useMemo(() => {
    if (!analysis) return null;
    if (selectedRecord?.source === "log" && selectedRecord.kind === "access.log") {
      return analysis.log_name ?? analysis.packet_name ?? null;
    }
    return analysis.packet_name ?? analysis.log_name ?? null;
  }, [analysis, selectedRecord]);

  return (
    <div className="app-shell">
      <TopBar
        scenarios={scenarios}
        currentScenarioId={currentScenarioId}
        uploadedLabel={uploadedLabel}
        loading={analysisLoading}
        onScenarioChange={(id) => void loadScenario(id)}
        onOpenUpload={() => setUploadOpen(true)}
        timeSettings={timeSettings}
        onApplyTimeSettings={handleApplyTimeSettings}
        tutorEnabled={tutorEnabled}
        onToggleTutor={() => setTutorEnabled((prev) => !prev)}
        onOpenGlossary={handleOpenGlossary}
        exportDisabled={!analysis}
        exportBusy={exportBusy}
        onExportCsv={() => void handleExportCsv()}
        onExportNote={() => void handleExportNote()}
      />

      {exportFeedback && (
        <div
          className={`export-feedback${exportFeedback.kind === "error" ? " export-feedback--error" : ""}`}
          role={exportFeedback.kind === "error" ? "alert" : "status"}
        >
          <p className="export-feedback__msg">
            <span
              className={`status-dot ${exportFeedback.kind === "error" ? "status-dot--danger" : "status-dot--ok"}`}
              aria-hidden="true"
            />
            <span>{exportFeedback.message}</span>
          </p>
          <button
            type="button"
            className="export-feedback__close"
            aria-label="내보내기 알림 닫기"
            onClick={() => setExportFeedback(null)}
          >
            닫기
          </button>
        </div>
      )}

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
          {analysis?.unsupported_log ? (
            <>
              <UnsupportedLogNotice
                notice={analysis.unsupported_log}
                logName={analysis.log_name}
                onUploadAnother={() => setUploadOpen(true)}
                onResetToDefaultScenario={() => void loadScenario(DEFAULT_SCENARIO_ID)}
              />
              {analysis.records.length > 0 ? (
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
                  evidenceSteps={evidenceSteps}
                  evidenceIndex={evidenceIndex}
                  evidenceLoading={evidenceLoading}
                  onEvidencePrev={handleEvidencePrev}
                  onEvidenceNext={handleEvidenceNext}
                  onEvidenceJump={jumpToEvidenceIndex}
                  highlightedRecordId={highlightedRecordId}
                  scrollRequestKey={scrollRequestKey}
                  glossary={glossary}
                  timeZone={timeSettings.log_tz}
                />
              ) : null}
            </>
          ) : analysisLoading && !analysis ? (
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
              evidenceSteps={evidenceSteps}
              evidenceIndex={evidenceIndex}
              evidenceLoading={evidenceLoading}
              onEvidencePrev={handleEvidencePrev}
              onEvidenceNext={handleEvidenceNext}
              onEvidenceJump={jumpToEvidenceIndex}
              highlightedRecordId={highlightedRecordId}
              scrollRequestKey={scrollRequestKey}
              glossary={glossary}
              timeZone={timeSettings.log_tz}
            />
          )}
        </main>

        <Inspector
          selectedRecord={selectedRecord}
          selectedEvent={selectedEvent}
          selectedAlert={selectedAlert}
          dissect={dissect}
          loading={dissectLoading}
          error={dissectError}
          windowSeconds={timeSettings.window_seconds}
          timeZone={timeSettings.log_tz}
          tutorEnabled={tutorEnabled}
          onPivotIp={handlePivotIp}
          onPivotWindow={handlePivotWindow}
          onPivotFollowup={handlePivotFollowup}
          pivotFeedback={pivotFeedback}
          glossary={glossary}
          filters={queryFilters}
          filename={queryFilename}
        />
      </div>

      <GlossaryDrawer
        isOpen={glossaryOpen}
        onClose={handleCloseGlossary}
        glossary={glossary}
        loading={glossaryLoading}
        error={glossaryError}
      />

      <UploadModal
        isOpen={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onUploaded={handleUploaded}
        timeSettings={timeSettings}
      />
    </div>
  );
}

export default App;
