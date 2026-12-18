import type {
  AnalyzeResponse,
  DissectResponse,
  EvidenceResponse,
  GlossaryMap,
  QueryTranslateRequest,
  QueryTranslateResponse,
  ScenarioItem,
  TimeSettings,
} from "../types/api";

export type DissectRequest =
  | { scenario_id: string; record_id: string }
  | {
      record: {
        line_number: number;
        kind: string;
        fields: Record<string, string | null>;
        raw: string;
      };
      source: "log" | "packet";
    };

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });

  if (!response.ok) {
    let detail = `요청에 실패했습니다 (HTTP ${response.status})`;
    try {
      const payload = (await response.json()) as { detail?: unknown };
      if (typeof payload.detail === "string" && payload.detail.trim()) {
        detail = payload.detail;
      }
    } catch {
      // Non-JSON error body: fall back to status message.
    }
    throw new Error(detail);
  }

  return (await response.json()) as T;
}

export function fetchScenarios(signal?: AbortSignal): Promise<ScenarioItem[]> {
  return requestJson<ScenarioItem[]>("/api/scenarios", {
    method: "GET",
    signal,
  });
}

export function analyzeScenario(
  scenarioId: string,
  signal?: AbortSignal,
  timeSettings?: Partial<TimeSettings>,
): Promise<AnalyzeResponse> {
  const params = new URLSearchParams();
  if (timeSettings?.log_tz) {
    params.set("log_tz", timeSettings.log_tz);
  }
  if (timeSettings?.sshd_year != null) {
    params.set("sshd_year", String(timeSettings.sshd_year));
  }
  if (timeSettings?.window_seconds != null) {
    params.set("window_seconds", String(timeSettings.window_seconds));
  }
  const query = params.toString();
  const url = `/api/analyze/scenario/${encodeURIComponent(scenarioId)}${query ? `?${query}` : ""}`;
  return requestJson<AnalyzeResponse>(url, {
    method: "POST",
    signal,
  });
}

export function fetchAlertEvidence(
  alertId: string,
  scenarioId: string,
  signal?: AbortSignal,
): Promise<EvidenceResponse> {
  const params = new URLSearchParams({ scenario_id: scenarioId });
  return requestJson<EvidenceResponse>(
    `/api/alerts/${encodeURIComponent(alertId)}/evidence?${params.toString()}`,
    {
      method: "GET",
      signal,
    },
  );
}

export function dissectRecord(
  payload: DissectRequest,
  signal?: AbortSignal,
): Promise<DissectResponse> {
  return requestJson<DissectResponse>("/api/records/dissect", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function fetchGlossary(signal?: AbortSignal): Promise<GlossaryMap> {
  return requestJson<GlossaryMap>("/api/glossary", {
    method: "GET",
    signal,
  });
}

export function translateQuery(
  payload: QueryTranslateRequest,
  signal?: AbortSignal,
): Promise<QueryTranslateResponse> {
  // Backend _parse_record rejects extra RecordItem keys (record_id, source).
  const selectedRecord = payload.selected_record
    ? {
        line_number: payload.selected_record.line_number,
        kind: payload.selected_record.kind,
        fields: payload.selected_record.fields,
        raw: payload.selected_record.raw,
      }
    : null;

  const body = {
    filters: payload.filters ?? [],
    filename: payload.filename ?? null,
    selected_alert: payload.selected_alert ?? null,
    selected_record: selectedRecord,
  };

  return requestJson<QueryTranslateResponse>("/api/query/translate", {
    method: "POST",
    body: JSON.stringify(body),
    signal,
  });
}
