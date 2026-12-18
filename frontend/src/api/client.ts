import type {
  AnalyzeResponse,
  DissectResponse,
  EvidenceResponse,
  ExportCsvPayload,
  ExportNotePayload,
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

export function buildApiUrl(path: string): string {
  const rawBase =
    typeof import.meta !== "undefined" && import.meta.env
      ? import.meta.env.VITE_API_BASE_URL
      : undefined;
  const base =
    typeof rawBase === "string" ? rawBase.trim().replace(/\/+$/, "") : "";
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return base ? `${base}${normalizedPath}` : normalizedPath;
}

async function readErrorDetail(
  response: Response,
  fallback: string,
): Promise<string> {
  try {
    const payload = (await response.json()) as { detail?: unknown };
    if (typeof payload.detail === "string" && payload.detail.trim()) {
      return payload.detail.trim();
    }
  } catch {
    // Non-JSON error body: fall back to status message.
  }
  return fallback;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(buildApiUrl(path), {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });

  if (!response.ok) {
    const detail = await readErrorDetail(
      response,
      `요청에 실패했습니다 (HTTP ${response.status})`,
    );
    throw new Error(detail);
  }

  return (await response.json()) as T;
}

async function requestBlob(
  path: string,
  accept: string,
  payload: unknown,
  fallbackError: string,
  signal?: AbortSignal,
): Promise<Blob> {
  const response = await fetch(buildApiUrl(path), {
    method: "POST",
    headers: {
      Accept: accept,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
    signal,
  });

  if (!response.ok) {
    const detail = await readErrorDetail(
      response,
      `${fallbackError} (HTTP ${response.status})`,
    );
    throw new Error(detail);
  }

  return await response.blob();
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
  const path = `/api/analyze/scenario/${encodeURIComponent(scenarioId)}${query ? `?${query}` : ""}`;
  return requestJson<AnalyzeResponse>(path, {
    method: "POST",
    signal,
  });
}

export async function analyzeUpload(
  formData: FormData,
  signal?: AbortSignal,
): Promise<AnalyzeResponse> {
  // Let the browser set multipart/form-data with boundary automatically.
  const response = await fetch(buildApiUrl("/api/analyze/upload"), {
    method: "POST",
    headers: {
      Accept: "application/json",
    },
    body: formData,
    signal,
  });

  if (!response.ok) {
    if (response.status === 413) {
      const detail = await readErrorDetail(
        response,
        "업로드 파일 크기가 10MB 제한을 초과했습니다.",
      );
      throw new Error(
        detail.includes("10MB")
          ? detail
          : `업로드 파일 크기가 10MB 제한을 초과했습니다 (${detail})`,
      );
    }
    const fallback =
      response.status >= 400 && response.status < 500
        ? `업로드한 파일을 분석할 수 없습니다. 파일 형식과 설정을 확인해 주세요 (HTTP ${response.status}).`
        : `파일 분석 중 서버 오류가 발생했습니다 (HTTP ${response.status}).`;
    throw new Error(await readErrorDetail(response, fallback));
  }

  return (await response.json()) as AnalyzeResponse;
}

export function exportCsv(
  payload: ExportCsvPayload,
  signal?: AbortSignal,
): Promise<Blob> {
  return requestBlob(
    "/api/export/csv",
    "text/csv, application/json",
    payload,
    "CSV 내보내기에 실패했습니다",
    signal,
  );
}

export function exportNote(
  payload: ExportNotePayload,
  signal?: AbortSignal,
): Promise<Blob> {
  return requestBlob(
    "/api/export/note",
    "text/markdown, application/json",
    payload,
    "공부 노트 내보내기에 실패했습니다",
    signal,
  );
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
