import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import type { QueryTranslateResponse } from "../api/pr3Client";

export interface QueryCopyPanelProps {
  query: QueryTranslateResponse | null;
  loading?: boolean;
  error?: string | null;
}

type QueryKey = "wireshark" | "tshark" | "suricata" | "awk";

interface QueryEntry {
  key: QueryKey;
  label: string;
  value: string;
}

const FEEDBACK_MS = 2000;

const sectionStyle: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: "8px",
  paddingTop: "10px",
  borderTop: "var(--border)",
  color: "var(--text-primary)",
  fontFamily: "var(--font-sans)",
  wordBreak: "keep-all",
};

const headingStyle: CSSProperties = {
  margin: 0,
  fontSize: "12px",
  fontWeight: 600,
  color: "var(--text-secondary)",
};

const listStyle: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: "8px",
};

const cardStyle: CSSProperties = {
  padding: "8px 10px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  display: "flex",
  flexDirection: "column",
  gap: "6px",
};

const cardHeaderStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
};

const labelStyle: CSSProperties = {
  fontSize: "11px",
  fontWeight: 600,
  color: "var(--text-secondary)",
  fontFamily: "var(--font-mono)",
  wordBreak: "normal",
};

const copyBtnStyle: CSSProperties = {
  padding: "2px 8px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-panel)",
  color: "var(--text-primary)",
  fontSize: "11px",
  fontWeight: 500,
  flexShrink: 0,
};

const copyBtnCopiedStyle: CSSProperties = {
  ...copyBtnStyle,
  border: "1px solid var(--status-ok)",
  color: "var(--status-ok)",
};

const copyBtnFailedStyle: CSSProperties = {
  ...copyBtnStyle,
  border: "1px solid var(--status-danger)",
  color: "var(--status-danger)",
};

const codeBlockStyle: CSSProperties = {
  margin: 0,
  padding: "6px 8px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-base, var(--bg-app))",
  color: "var(--text-primary)",
  fontFamily: "var(--font-mono)",
  fontSize: "11px",
  lineHeight: 1.5,
  whiteSpace: "pre-wrap",
  wordBreak: "break-all",
  overflowX: "auto",
};

const statusBoxStyle: CSSProperties = {
  padding: "9px 10px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  color: "var(--text-secondary)",
  fontSize: "12px",
};

const errorBoxStyle: CSSProperties = {
  ...statusBoxStyle,
  border: "1px solid var(--status-danger)",
  color: "var(--text-primary)",
};

const reasonTextStyle: CSSProperties = {
  margin: 0,
  fontSize: "11px",
  lineHeight: 1.45,
  color: "var(--text-muted)",
};

const srOnlyStyle: CSSProperties = {
  position: "absolute",
  width: "1px",
  height: "1px",
  padding: 0,
  margin: "-1px",
  overflow: "hidden",
  clip: "rect(0, 0, 0, 0)",
  whiteSpace: "nowrap",
  border: 0,
};

async function copyTextWithFallback(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Clipboard API failed (e.g. non-secure context or permission denied); fall back.
    }
  }

  if (typeof document === "undefined" || !document.body) {
    return false;
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "-9999px";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);

  const previousFocus =
    document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;

  try {
    textarea.focus();
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return (
      typeof document.execCommand === "function" &&
      document.execCommand("copy")
    );
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
    if (previousFocus && previousFocus.isConnected) {
      previousFocus.focus();
    }
  }
}

export function QueryCopyPanel({
  query,
  loading = false,
  error = null,
}: QueryCopyPanelProps) {
  const [feedback, setFeedback] = useState<{
    key: QueryKey;
    label: string;
    status: "copied" | "failed";
  } | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const entries = useMemo<QueryEntry[]>(() => {
    if (!query) {
      return [];
    }
    const candidates: Array<{
      key: QueryKey;
      label: string;
      value: string | null;
    }> = [
      { key: "wireshark", label: "Wireshark", value: query.wireshark },
      { key: "tshark", label: "tshark", value: query.tshark },
      { key: "suricata", label: "Suricata", value: query.suricata },
      { key: "awk", label: "awk", value: query.awk },
    ];
    return candidates
      .filter(
        (item): item is QueryEntry =>
          typeof item.value === "string" && item.value.trim().length > 0,
      );
  }, [query]);

  const handleCopy = async (entry: QueryEntry) => {
    const ok = await copyTextWithFallback(entry.value);
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    setFeedback({
      key: entry.key,
      label: entry.label,
      status: ok ? "copied" : "failed",
    });
    timerRef.current = window.setTimeout(() => {
      setFeedback(null);
      timerRef.current = null;
    }, FEEDBACK_MS);
  };

  const liveAnnouncement =
    feedback === null
      ? ""
      : feedback.status === "copied"
        ? `${feedback.label} 쿼리가 복사되었습니다.`
        : `${feedback.label} 쿼리 복사에 실패했습니다.`;

  return (
    <section
      className="query-copy-panel"
      aria-label="번역 쿼리 복사"
      style={sectionStyle}
    >
      <h3 style={headingStyle}>번역 쿼리</h3>

      <span role="status" aria-live="polite" style={srOnlyStyle}>
        {liveAnnouncement}
      </span>

      {loading ? (
        <div role="status" style={statusBoxStyle}>
          번역 쿼리를 만드는 중입니다...
        </div>
      ) : error ? (
        <div role="alert" style={errorBoxStyle}>
          쿼리 번역 오류: {error}
        </div>
      ) : entries.length === 0 ? (
        <div style={statusBoxStyle}>
          {query?.reason || "표시할 번역 쿼리가 없습니다."}
        </div>
      ) : (
        <div style={listStyle}>
          {entries.map((entry) => {
            const isCopied =
              feedback?.key === entry.key && feedback.status === "copied";
            const isFailed =
              feedback?.key === entry.key && feedback.status === "failed";
            const buttonText = isCopied
              ? "복사됨"
              : isFailed
                ? "복사 실패"
                : "복사";

            return (
              <div key={entry.key} style={cardStyle}>
                <div style={cardHeaderStyle}>
                  <span style={labelStyle}>{entry.label}</span>
                  <button
                    type="button"
                    className="query-copy-panel__copy-btn"
                    aria-label={`${entry.label} 쿼리 복사`}
                    onClick={() => void handleCopy(entry)}
                    style={
                      isCopied
                        ? copyBtnCopiedStyle
                        : isFailed
                          ? copyBtnFailedStyle
                          : copyBtnStyle
                    }
                  >
                    {buttonText}
                  </button>
                </div>
                <pre style={codeBlockStyle}>
                  <code>{entry.value}</code>
                </pre>
              </div>
            );
          })}

          {query?.reason && <p style={reasonTextStyle}>{query.reason}</p>}
        </div>
      )}
    </section>
  );
}

export default QueryCopyPanel;
