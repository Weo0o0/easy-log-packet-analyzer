import { useCallback } from "react";

type ReasonCode = "empty" | "binary" | "missing_timestamp" | "format_mismatch";

export interface UnsupportedLogNotice {
  reason_code: ReasonCode;
  reason: string;
  preview_lines: string[];
  preview_truncated: boolean;
  log_name: string;
}

const SUPPORTED_FORMATS = [
  {
    name: "Linux auth.log (sshd)",
    example:
      "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50",
  },
  {
    name: "Apache/Nginx access.log",
    example:
      '192.0.2.88 - - [10/Mar/2026:11:00:00 +0900] "GET /admin HTTP/1.1" 401 128',
  },
  {
    name: "Windows .evtx",
    example: "Event ID 4624: User authentication request",
  },
  {
    name: "패킷 .pcap / .pcapng",
    example: "TCP handshake packets between 192.0.2.10 and 203.0.113.50",
  },
];


export function UnsupportedLogNotice({
  notice,
  onClose,
  onResetToDefaultScenario,
}: {
  notice: UnsupportedLogNotice;
  onClose: () => void;
  onResetToDefaultScenario: () => void;
}) {
  const handleClose = useCallback(() => {
    onClose();
  }, [onClose]);

  const handleResetScenario = useCallback(() => {
    onResetToDefaultScenario();
  }, [onResetToDefaultScenario]);

  const truncatedHint = notice.preview_truncated
    ? <p className="unsupported-log__hint">원문은 일부만 표시됩니다.</p>
    : null;

  const emptyPreview = notice.preview_lines.length === 0
    ? <p className="unsupported-log__empty">미리볼 원문이 없습니다.</p>
    : null;

  return (
    <div
      className="unsupported-log-notice"
      aria-labelledby="unsupported-log-title"
      role="alert"
    >
      <h3 id="unsupported-log-title" className="unsupported-log__title">
        {notice.reason}
      </h3>
      <p className="unsupported-log__log-name">
        {notice.log_name}
      </p>

      <div className="unsupported-log__formats">
        <h4 className="unsupported-log__formats-heading">지원되는 로그 형식</h4>
        <ul className="unsupported-log__formats-list">
          {SUPPORTED_FORMATS.map((fmt, idx) => (
            <li key={idx} className="unsupported-log__format-item">
              <span className="unsupported-log__format-name">
                {fmt.name}
              </span>
              <span className="unsupported-log__format-example">
                {fmt.example}
              </span>
            </li>
          ))}
        </ul>
      </div>

      <div className="unsupported-log__preview-wrapper">
        <h4 className="unsupported-log__preview-heading">원문 미리보기</h4>
        {emptyPreview}
        {truncatedHint}
        {notice.preview_lines.length > 0 && (
          <div
            className="unsupported-log__preview-scroll"
            aria-label="로그 원문 미리보기"
          >
            <code className="unsupported-log__preview-code">
              {notice.preview_lines.map((line, idx) => (
                <div key={idx} className="unsupported-log__preview-line">
                  {line}
                </div>
              ))}
            </code>
          </div>
        )}
      </div>

      <div className="unsupported-log__buttons" style={{ display: "flex", gap: "8px", marginTop: "12px" }}>
        <button
          className="topbar__btn"
          onClick={handleClose}
          type="button"
        >
          다른 파일 올리기
        </button>
        <button
          className="topbar__btn"
          onClick={handleResetScenario}
          type="button"
        >
          기본 예시 시나리오로 돌아가기
        </button>
      </div>
    </div>
  );
}