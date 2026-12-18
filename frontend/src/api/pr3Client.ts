import type { AlertItem, RecordItem } from "../types/api";

export interface GlossaryEntry {
  뜻: string;
  분류: string;
  비유: string;
}

export type GlossaryMap = Record<string, GlossaryEntry>;

export interface EvidenceStep {
  index: number;
  total: number;
  when: string | null;
  when_text: string;
  number: number;
  summary: string;
  explanation: string;
  related_packets: number[];
  chain: string[];
}

export interface AlertEvidenceResponse {
  alert: AlertItem;
  steps: EvidenceStep[];
}

export interface QueryFilterCondition {
  field: string;
  op?: string;
  value: string;
}

export type QueryTranslateRecord = Pick<
  RecordItem,
  "line_number" | "kind" | "fields" | "raw"
>;

export interface QueryTranslateRequest {
  filters?: QueryFilterCondition[];
  filename?: string | null;
  selected_alert?: AlertItem | null;
  selected_record?: RecordItem | QueryTranslateRecord | null;
}

export interface QueryTranslateResponse {
  wireshark: string | null;
  tshark: string | null;
  awk: string | null;
  suricata: string | null;
  reason: string | null;
}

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

export function fetchGlossary(signal?: AbortSignal): Promise<GlossaryMap> {
  return requestJson<GlossaryMap>("/api/glossary", {
    method: "GET",
    signal,
  });
}

export function fetchAlertEvidence(
  alertId: string,
  scenarioId: string,
  signal?: AbortSignal,
): Promise<AlertEvidenceResponse> {
  const params = new URLSearchParams({ scenario_id: scenarioId });
  return requestJson<AlertEvidenceResponse>(
    `/api/alerts/${encodeURIComponent(alertId)}/evidence?${params.toString()}`,
    {
      method: "GET",
      signal,
    },
  );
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
