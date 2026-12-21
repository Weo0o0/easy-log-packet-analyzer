import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { translateQuery } from "../api/client";
import type { InspectorProps, QueryTranslateResponse } from "../types/api";
import { lookupExactGlossaryTerm } from "../utils/glossary";
import { formatRecordTime } from "../utils/time";
import { GlossaryTooltip } from "./GlossaryTooltip";
import { QueryCopyPanel } from "./QueryCopyPanel";

const MONO_FONT = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

const asideStyle: CSSProperties = {
  width: "380px",
  minWidth: "360px",
  maxWidth: "400px",
  flexShrink: 0,
  height: "100%",
  minHeight: 0,
  display: "flex",
  flexDirection: "column",
  gap: "12px",
  padding: "12px",
  overflowY: "auto",
  backgroundColor: "#161a20",
  borderLeft: "1px solid #2a303a",
  boxSizing: "border-box",
  color: "#e5e7eb",
  wordBreak: "keep-all",
};

const headerStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
  paddingBottom: "8px",
  borderBottom: "1px solid #2a303a",
};

const sectionTitleStyle: CSSProperties = {
  margin: "0 0 6px 0",
  fontSize: "12px",
  fontWeight: 600,
  color: "#9ca3af",
};

const rawBoxStyle: CSSProperties = {
  margin: 0,
  padding: "10px",
  fontFamily: MONO_FONT,
  fontSize: "12px",
  lineHeight: 1.5,
  color: "#e5e7eb",
  backgroundColor: "#0f1115",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  whiteSpace: "pre-wrap",
  wordBreak: "break-all",
};

const badgeStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  gap: "5px",
  padding: "2px 7px",
  fontSize: "11px",
  borderRadius: "4px",
  backgroundColor: "#1c2129",
  border: "1px solid #2a303a",
  color: "#e5e7eb",
};

const dotStyle: CSSProperties = {
  width: "6px",
  height: "6px",
  borderRadius: "50%",
  display: "inline-block",
  flexShrink: 0,
};

const CONTEXT_VALUE_KEYS = [
  "srcip",
  "src",
  "dst",
  "sport",
  "dport",
  "flags",
  "status",
  "method",
  "user",
  "service",
  "proto",
  "type",
] as const;

function formatPacketContext(fields: Record<string, string | null>): string {
  const src = fields.src ?? fields.srcip ?? null;
  const dst = fields.dst ?? null;
  const sport = fields.sport ?? fields.srcport ?? null;
  const dport = fields.dport ?? null;
  const flags = fields.flags?.trim() || null;
  const proto = fields.proto?.trim() || fields.service?.trim() || null;
  const parts: string[] = [];
  if (src && dst) {
    const left = sport ? `${src}:${sport}` : src;
    const right = dport ? `${dst}:${dport}` : dst;
    parts.push(`${left}에서 ${right}로 보낸 패킷입니다.`);
  } else if (src) {
    parts.push(`${src}에서 보낸 패킷입니다.`);
  }
  if (proto) parts.push(`프로토콜은 ${proto}입니다.`);
  if (flags) parts.push(`플래그 ${flags}가 보여 연결 상태를 확인할 수 있습니다.`);
  return parts.join(" ").trim();
}

function formatLogContext(fields: Record<string, string | null>, kind: string): string {
  const src = fields.srcip ?? fields.src ?? null;
  const user = fields.user ?? null;
  const status = fields.status ?? null;
  const method = fields.method ?? null;
  const path = fields.path ?? null;
  const parts: string[] = [];
  if (kind.includes("sshd")) {
    parts.push("SSH 인증 로그입니다.");
    if (user && src) parts.push(`${src}에서 ${user} 계정으로 시도한 기록입니다.`);
    else if (src) parts.push(`${src}에서 온 접속 기록입니다.`);
  } else if (kind === "access.log" || method || path) {
    parts.push("웹 접근 로그입니다.");
    const req = [method, path].filter(Boolean).join(" ");
    if (src && req) parts.push(`${src}의 ${req} 요청입니다.`);
    else if (src) parts.push(`${src}에서 온 요청입니다.`);
    if (status) parts.push(`응답 상태는 ${status}입니다.`);
  } else {
    parts.push("로그 기록입니다.");
    if (src) parts.push(`출발지는 ${src}입니다.`);
    if (user) parts.push(`계정은 ${user}입니다.`);
  }
  return parts.join(" ").trim();
}

function buildContextNote(
  selectedRecord: InspectorProps["selectedRecord"],
  selectedEvent: InspectorProps["selectedEvent"],
  timeZone: string,
): string {
  if (!selectedRecord) return "";
  const time = formatRecordTime(selectedEvent?.when ?? null, timeZone).primary;
  const base =
    selectedRecord.source === "packet"
      ? formatPacketContext(selectedRecord.fields)
      : formatLogContext(selectedRecord.fields, selectedRecord.kind);
  const extra = time !== "-"
    ? ` 선택 시간대 기준 시각은 ${time}입니다.`
    : "";
  const tail = " 같은 출발지·같은 시각대의 전후 기록과 함께 비교해 보세요.";
  return `${base}${extra}${tail}`.trim();
}

const statusBoxStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "8px",
  padding: "10px",
  fontSize: "12px",
  backgroundColor: "#1c2129",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  color: "#d1d5db",
};

export function Inspector({
  selectedRecord,
  selectedEvent = null,
  selectedAlert = null,
  dissect,
  loading,
  error,
  windowSeconds = 5,
  timeZone = "Asia/Seoul",
  tutorEnabled = true,
  onPivotIp,
  onPivotWindow,
  onPivotFollowup,
  pivotFeedback = null,
  glossary = {},
  filters = [],
  filename = null,
}: InspectorProps) {
  const [translatedQuery, setTranslatedQuery] =
    useState<QueryTranslateResponse | null>(null);
  const [queryLoading, setQueryLoading] = useState<boolean>(false);
  const [queryError, setQueryError] = useState<string | null>(null);

  const filtersKey = useMemo(() => JSON.stringify(filters), [filters]);
  const hasQueryInput =
    filters.length > 0 || selectedRecord !== null || selectedAlert !== null;

  useEffect(() => {
    if (!hasQueryInput) {
      setTranslatedQuery(null);
      setQueryLoading(false);
      setQueryError(null);
      return;
    }

    const controller = new AbortController();
    setQueryLoading(true);
    setQueryError(null);

    translateQuery(
      {
        filters,
        filename,
        selected_alert: selectedAlert,
        selected_record: selectedRecord,
      },
      controller.signal,
    )
      .then((res) => {
        if (!controller.signal.aborted) {
          setTranslatedQuery(res);
        }
      })
      .catch((err) => {
        if (
          controller.signal.aborted ||
          (err instanceof DOMException && err.name === "AbortError")
        ) {
          return;
        }
        setTranslatedQuery(null);
        setQueryError(
          err instanceof Error
            ? err.message
            : "번역 쿼리를 불러오지 못했습니다.",
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setQueryLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
    // filtersKey captures structural equality of filters array.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filtersKey, filename, selectedAlert, selectedRecord, hasQueryInput]);

  const isLog = selectedRecord?.source === "log";
  const pivotIp =
    selectedRecord?.fields.srcip ?? selectedRecord?.fields.src ?? null;
  const followupIp = pivotIp ?? selectedAlert?.track_value ?? null;
  const canPivotWindow =
    selectedEvent !== null && selectedEvent.timestampMs !== null;

  const tutorWhy =
    selectedAlert?.why?.trim() ||
    (selectedRecord
      ? `선택한 ${isLog ? "로그" : "패킷"}의 출발지·종류·시각 흐름을 확인합니다.`
      : "");
  const tutorNext =
    selectedAlert?.next_steps?.trim() ||
    "같은 IP의 전후 기록과 후속 성공·응답 여부를 비교하세요.";
  const tutorCaution =
    selectedAlert?.caution?.trim() ||
    "단일 기록만으로 공격을 단정하지 말고 정상 작업 여부를 함께 확인하세요.";
  const contextNote = buildContextNote(selectedRecord, selectedEvent, timeZone);
  const recordTime = formatRecordTime(selectedEvent?.when ?? null, timeZone);
  const contextPairs = selectedRecord
    ? CONTEXT_VALUE_KEYS.flatMap((key) => {
        const value = selectedRecord.fields[key];
        return value ? [{ key, value }] : [];
      }).slice(0, 6)
    : [];

  return (
    <aside className="inspector-pane inspector" aria-label="선택한 기록 해부" style={asideStyle}>
      <div style={headerStyle}>
        <h2 style={{ margin: 0, fontSize: "14px", fontWeight: 600, color: "#e5e7eb" }}>
          인스펙터
        </h2>
        {selectedRecord && (
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <span style={badgeStyle}>
              <span
                aria-hidden="true"
                style={{ ...dotStyle, backgroundColor: isLog ? "#3b82f6" : "#22c55e" }}
              />
              <span>{isLog ? "로그" : "패킷"}</span>
            </span>
            <span
              className="monospace"
              style={{ fontFamily: MONO_FONT, fontSize: "11px", color: "#9ca3af" }}
            >
              #{selectedRecord.line_number}
            </span>
          </div>
        )}
      </div>

      {!selectedRecord && !loading && !error ? (
        <div style={{ ...statusBoxStyle, color: "#9ca3af" }}>
          <span>표에서 이벤트 행을 선택하면 원본 기록과 한 줄 해부 결과가 표시됩니다.</span>
        </div>
      ) : (
        <>
          {selectedRecord && (
            <section aria-label="원본 기록">
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "8px",
                  marginBottom: "6px",
                }}
              >
                <h3 style={{ ...sectionTitleStyle, margin: 0 }}>
                  {isLog ? "원본 로그" : "원본 패킷"}
                </h3>
                {selectedRecord.kind && (
                  <span style={{ fontSize: "11px", color: "#9ca3af" }}>
                    <GlossaryTooltip
                      text={selectedRecord.kind}
                      glossary={glossary}
                      align="right"
                    />
                  </span>
                )}
              </div>
              <pre className="monospace" style={rawBoxStyle}>
                {selectedRecord.raw}
              </pre>
            </section>
          )}

          {selectedRecord && (
            <section aria-label="맥락 설명" style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              <h3 style={sectionTitleStyle}>이 줄 맥락</h3>
              <div
                style={{
                  padding: "10px",
                  backgroundColor: "#1c2129",
                  border: "1px solid #2a303a",
                  borderRadius: "6px",
                  display: "flex",
                  flexDirection: "column",
                  gap: "8px",
                }}
              >
                <p style={{ margin: 0, fontSize: "12px", lineHeight: 1.5, color: "#d1d5db" }}>
                  {contextNote}
                </p>
                <dl style={{ margin: 0, display: "grid", gridTemplateColumns: "84px 1fr", gap: "6px 8px", fontSize: "11px" }}>
                  <dt style={{ margin: 0, color: "#9ca3af" }}>시각</dt>
                  <dd style={{ margin: 0, color: "#e5e7eb" }}>
                    <div className="monospace" style={{ fontFamily: MONO_FONT, wordBreak: "normal" }}>{recordTime.primary}</div>
                    {recordTime.secondary && (
                      <div className="monospace" style={{ fontFamily: MONO_FONT, marginTop: "2px", color: "#9ca3af", fontSize: "10px", wordBreak: "normal" }}>
                        {recordTime.secondary}
                      </div>
                    )}
                  </dd>
                  {contextPairs.map((pair) => {
                    const label =
                      pair.key === "srcip" || pair.key === "src"
                        ? "출발지"
                        : pair.key === "dst"
                          ? "목적지"
                          : pair.key === "sport"
                            ? "출발 포트"
                            : pair.key === "dport"
                              ? "목적 포트"
                              : pair.key === "flags"
                                ? "플래그"
                                : pair.key === "status"
                                  ? "상태 코드"
                                  : pair.key === "method"
                                    ? "메서드"
                                    : pair.key === "user"
                                      ? "사용자"
                                      : pair.key === "service"
                                        ? "서비스"
                                        : pair.key === "proto"
                                          ? "프로토콜"
                                          : "종류";
                    return (
                      <div key={pair.key} style={{ display: "contents" }}>
                        <dt style={{ margin: 0, color: "#9ca3af" }}>
                          <GlossaryTooltip text={label} glossary={glossary} />
                        </dt>
                        <dd className="monospace" style={{ margin: 0, color: "#e5e7eb", fontFamily: MONO_FONT, wordBreak: "break-all" }}>
                          {pair.key === "sport" || pair.key === "dport" || pair.key === "flags" ? (
                            <GlossaryTooltip text={pair.value} glossary={glossary} mono />
                          ) : (
                            pair.value
                          )}
                        </dd>
                      </div>
                    );
                  })}
                </dl>
              </div>
            </section>
          )}

          {selectedRecord && (
            <section className="pivot-section" aria-label="1클릭 피벗">
              <h3 style={sectionTitleStyle}>1클릭 피벗</h3>
              <div className="pivot-actions">
                <button
                  type="button"
                  className="pivot-btn"
                  disabled={!pivotIp}
                  onClick={() => {
                    if (pivotIp) onPivotIp?.(pivotIp);
                  }}
                >
                  이 IP만 보기
                </button>
                <button
                  type="button"
                  className="pivot-btn mono"
                  disabled={!canPivotWindow}
                  onClick={() => {
                    if (selectedEvent && selectedEvent.timestampMs !== null) {
                      onPivotWindow?.(selectedEvent);
                    }
                  }}
                >
                  ±{windowSeconds}초 주변 보기
                </button>
                <button
                  type="button"
                  className="pivot-btn"
                  disabled={!followupIp}
                  onClick={() => onPivotFollowup?.(selectedRecord)}
                >
                  후속 성공 확인
                </button>
              </div>
              {pivotFeedback && (
                <p className="pivot-feedback" role="status">
                  {pivotFeedback}
                </p>
              )}
            </section>
          )}

          {tutorEnabled && (selectedAlert || selectedRecord) && (
            <section className="tutor-box" aria-label="튜터 해설">
              <h3 style={sectionTitleStyle}>튜터 해설</h3>
              <dl className="tutor-box__list">
                <div className="tutor-box__row">
                  <dt className="tutor-box__term">왜 봐야 하나요</dt>
                  <dd className="tutor-box__desc">{tutorWhy}</dd>
                </div>
                <div className="tutor-box__row">
                  <dt className="tutor-box__term">다음 확인 단계</dt>
                  <dd className="tutor-box__desc">{tutorNext}</dd>
                </div>
                <div className="tutor-box__row">
                  <dt className="tutor-box__term">오해 주의</dt>
                  <dd className="tutor-box__desc">{tutorCaution}</dd>
                </div>
              </dl>
              <p className="tutor-box__disclaimer">
                자동 참고용이며 최종 판단은 사람이 합니다.
              </p>
            </section>
          )}

          <section aria-label="한 줄 해부실" style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            <h3 style={sectionTitleStyle}>한 줄 해부실</h3>

            {loading ? (
              <div role="status" style={statusBoxStyle}>
                <span
                  aria-hidden="true"
                  style={{ ...dotStyle, backgroundColor: "#3b82f6" }}
                />
                <span>해부 결과를 불러오는 중입니다...</span>
              </div>
            ) : error ? (
              <div role="alert" style={{ ...statusBoxStyle, borderColor: "#ef4444" }}>
                <span
                  aria-hidden="true"
                  style={{ ...dotStyle, backgroundColor: "#ef4444" }}
                />
                <span>해부 오류: {error}</span>
              </div>
            ) : dissect && dissect.pieces.length > 0 ? (
              <ol
                className="dissect-pieces"
                style={{
                  listStyle: "none",
                  margin: 0,
                  padding: 0,
                  display: "flex",
                  flexDirection: "column",
                  gap: "8px",
                }}
              >
                {dissect.pieces.map((piece) => {
                  const exactLabelMatch = lookupExactGlossaryTerm(
                    piece.label,
                    glossary,
                  );
                  const exactTextMatch = lookupExactGlossaryTerm(
                    piece.text,
                    glossary,
                  );
                  return (
                    <li
                      key={`${piece.number}-${piece.label}`}
                      style={{
                        padding: "8px 10px",
                        backgroundColor: "#1c2129",
                        border: "1px solid #2a303a",
                        borderRadius: "6px",
                        display: "flex",
                        flexDirection: "column",
                        gap: "5px",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                        <span
                          className="monospace"
                          style={{
                            fontFamily: MONO_FONT,
                            fontSize: "11px",
                            padding: "1px 5px",
                            borderRadius: "4px",
                            backgroundColor: "#0f1115",
                            border: "1px solid #3b82f6",
                            color: "#e5e7eb",
                          }}
                        >
                          {piece.number}
                        </span>
                        <span style={{ fontSize: "12px", fontWeight: 600, color: "#e5e7eb" }}>
                          {exactLabelMatch ? (
                            <GlossaryTooltip
                              text={piece.label}
                              term={exactLabelMatch.term}
                              glossary={glossary}
                            />
                          ) : (
                            piece.label
                          )}
                        </span>
                      </div>

                      <code
                        className="monospace"
                        style={{
                          fontFamily: MONO_FONT,
                          fontSize: "12px",
                          padding: "4px 6px",
                          borderRadius: "4px",
                          backgroundColor: "#0f1115",
                          border: "1px solid #2a303a",
                          color: "#e5e7eb",
                          wordBreak: "break-all",
                        }}
                      >
                        {exactTextMatch ? (
                          <GlossaryTooltip
                            text={piece.text}
                            term={exactTextMatch.term}
                            glossary={glossary}
                            mono
                          />
                        ) : (
                          piece.text
                        )}
                      </code>

                      <p
                        style={{
                          margin: 0,
                          fontSize: "12px",
                          lineHeight: 1.45,
                          color: "#9ca3af",
                        }}
                      >
                        {piece.explanation}
                      </p>
                    </li>
                  );
                })}
              </ol>
            ) : dissect ? (
              <div style={{ ...statusBoxStyle, color: "#9ca3af" }}>
                <span>이 기록에서 분리된 해부 항목이 없습니다.</span>
              </div>
            ) : (
              <div style={{ ...statusBoxStyle, color: "#9ca3af" }}>
                <span>해부 결과가 아직 없습니다.</span>
              </div>
            )}
          </section>
        </>
      )}

      {hasQueryInput && (
        <QueryCopyPanel
          query={translatedQuery}
          loading={queryLoading}
          error={queryError}
        />
      )}
    </aside>
  );
}

export default Inspector;
