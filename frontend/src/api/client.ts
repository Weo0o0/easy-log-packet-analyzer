import type {
  AnalyzeResponse,
  DissectResponse,
  ScenarioItem,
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
): Promise<AnalyzeResponse> {
  return requestJson<AnalyzeResponse>(
    `/api/analyze/scenario/${encodeURIComponent(scenarioId)}`,
    {
      method: "POST",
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
