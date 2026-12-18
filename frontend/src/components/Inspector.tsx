import type { CSSProperties } from "react";
import type { InspectorProps } from "../types/api";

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
  border: "1px solid #2a303a",
  borderRadius: "6px",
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
  dissect,
  loading,
  error,
}: InspectorProps) {
  const isLog = selectedRecord?.source === "log";

  return (
    <aside className="inspector" aria-label="기록 인스펙터" style={asideStyle}>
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
                    {selectedRecord.kind}
                  </span>
                )}
              </div>
              <pre className="monospace" style={rawBoxStyle}>
                {selectedRecord.raw}
              </pre>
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
                {dissect.pieces.map((piece) => (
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
                        {piece.label}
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
                      {piece.text}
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
                ))}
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
    </aside>
  );
}

export default Inspector;
