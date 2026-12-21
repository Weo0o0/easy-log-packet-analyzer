import type { UnsupportedLogNotice as UnsupportedLogNoticeData } from "../types/api";

const SUPPORTED_FORMATS = [
  {
    name: "Linux auth.log (sshd)",
    example: "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50",
  },
  {
    name: "Apache/Nginx access.log",
    example: '192.0.2.88 - - [10/Mar/2026:11:00:00 +0900] "GET /admin HTTP/1.1" 401 128',
  },
  {
    name: "Windows .evtx",
    example: "이벤트 ID 4625: 로그온 실패 (계정 로그온 기록)",
  },
  {
    name: "패킷 .pcap / .pcapng",
    example: "192.0.2.10 과 203.0.113.50 사이의 TCP 연결 패킷",
  },
];

export default function UnsupportedLogNotice({
  notice,
  logName,
  onUploadAnother,
  onResetToDefaultScenario,
}: {
  notice: UnsupportedLogNoticeData;
  logName?: string | null;
  onUploadAnother: () => void;
  onResetToDefaultScenario: () => void;
}) {
  const lines = notice.preview_lines ?? [];

  return (
    <section
      className="unsupported-log-notice"
      aria-labelledby="unsupported-log-title"
      data-testid="unsupported-log-notice"
    >
      <h3 id="unsupported-log-title" className="unsupported-log__title">
        이 로그 파일은 읽을 수 있는 줄이 없습니다
      </h3>
      <p className="unsupported-log__reason">{notice.reason}</p>
      {logName ? <p className="unsupported-log__log-name">파일: {logName}</p> : null}

      <div className="unsupported-log__formats">
        <h4 className="unsupported-log__formats-heading">지원하는 파일 형식</h4>
        <ul className="unsupported-log__formats-list">
          {SUPPORTED_FORMATS.map((fmt) => (
            <li key={fmt.name} className="unsupported-log__format-item">
              <span className="unsupported-log__format-name">{fmt.name}</span>
              <span className="unsupported-log__format-example">{fmt.example}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="unsupported-log__preview-wrapper">
        <h4 className="unsupported-log__preview-heading">올린 파일 원문 미리보기</h4>
        {lines.length === 0 ? (
          <p className="unsupported-log__empty">미리볼 원문이 없습니다.</p>
        ) : (
          <div className="unsupported-log__preview-scroll" aria-label="로그 원문 미리보기">
            <pre className="unsupported-log__preview-code">
              {lines.map((line, idx) => (
                <div key={idx} className="unsupported-log__preview-line">
                  {line === "" ? " " : line}
                </div>
              ))}
            </pre>
          </div>
        )}
        {notice.preview_truncated ? (
          <p className="unsupported-log__hint">원문 앞부분 일부만 표시합니다.</p>
        ) : null}
      </div>

      <div className="unsupported-log__buttons">
        <button className="topbar__btn" onClick={onUploadAnother} type="button">
          다른 파일 올리기
        </button>
        <button className="topbar__btn" onClick={onResetToDefaultScenario} type="button">
          기본 예시 시나리오로 돌아가기
        </button>
      </div>
    </section>
  );
}
