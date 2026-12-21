import { useEffect, useId, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { analyzeUpload } from "../api/client";
import type { AnalyzeResponse, TimeSettings, UploadLogType } from "../types/api";

export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export interface UploadModalProps {
  isOpen: boolean;
  onClose: () => void;
  onUploaded: (response: AnalyzeResponse) => void;
  timeSettings?: TimeSettings;
}

const DEFAULT_TIME_SETTINGS: TimeSettings = {
  log_tz: "Asia/Seoul",
  sshd_year: null,
  window_seconds: 5,
};

function detectLogType(filename: string): UploadLogType {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".evtx")) return "evtx";
  if (lower.includes("access")) return "access";
  return "sshd";
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function UploadModal({
  isOpen,
  onClose,
  onUploaded,
  timeSettings = DEFAULT_TIME_SETTINGS,
}: UploadModalProps) {
  const [logFile, setLogFile] = useState<File | null>(null);
  const [packetFile, setPacketFile] = useState<File | null>(null);
  const [logType, setLogType] = useState<UploadLogType>("sshd");
  const [submitting, setSubmitting] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [showPrivacyNote, setShowPrivacyNote] = useState(false);

  const titleId = useId();
  const noticeId = useId();
  const logInputId = useId();
  const packetInputId = useId();
  const logTypeId = useId();

  const logInputRef = useRef<HTMLInputElement | null>(null);
  const packetInputRef = useRef<HTMLInputElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (isOpen && !wasOpenRef.current) {
      previousFocusRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      setServerError(null);
      setShowPrivacyNote(false);
      closeButtonRef.current?.focus();
    } else if (!isOpen && wasOpenRef.current) {
      abortRef.current?.abort();
      abortRef.current = null;
      setSubmitting(false);
      const prev = previousFocusRef.current;
      previousFocusRef.current = null;
      if (prev && prev.isConnected) {
        prev.focus();
      }
    }
    wasOpenRef.current = isOpen;
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [isOpen, onClose]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  if (!isOpen) {
    return null;
  }

  const totalBytes = (logFile?.size ?? 0) + (packetFile?.size ?? 0);
  const isOverLimit = totalBytes > MAX_UPLOAD_BYTES;
  const hasAnyFile = logFile !== null || packetFile !== null;
  const canSubmit = hasAnyFile && !isOverLimit && !submitting;

  const handleLogFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0] ?? null;
    setLogFile(file);
    setServerError(null);
    if (file) {
      setLogType(detectLogType(file.name));
    }
  };

  const handlePacketFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0] ?? null;
    setPacketFile(file);
    setServerError(null);
  };

  const clearLogFile = () => {
    setLogFile(null);
    setServerError(null);
    if (logInputRef.current) {
      logInputRef.current.value = "";
    }
  };

  const clearPacketFile = () => {
    setPacketFile(null);
    setServerError(null);
    if (packetInputRef.current) {
      packetInputRef.current.value = "";
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!canSubmit) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setSubmitting(true);
    setServerError(null);

    const formData = new FormData();
    if (logFile) {
      formData.append("log_file", logFile);
    }
    if (packetFile) {
      formData.append("packet_file", packetFile);
    }
    formData.append("log_type", logType);
    formData.append("log_tz", timeSettings.log_tz);
    formData.append("window_seconds", String(timeSettings.window_seconds));

    try {
      const result = await analyzeUpload(formData, controller.signal);
      if (controller.signal.aborted) return;
      setLogFile(null);
      setPacketFile(null);
      if (logInputRef.current) logInputRef.current.value = "";
      if (packetInputRef.current) packetInputRef.current.value = "";
      onUploaded(result);
      onClose();
    } catch (error) {
      if (
        controller.signal.aborted ||
        (error instanceof DOMException && error.name === "AbortError")
      ) {
        return;
      }
      setServerError(
        error instanceof Error
          ? error.message
          : "파일을 분석하는 중 오류가 발생했습니다.",
      );
    } finally {
      if (!controller.signal.aborted) {
        setSubmitting(false);
      }
    }
  };

  return (
    <div className="upload-modal-overlay">
      <div
        className="upload-modal-backdrop"
        aria-hidden="true"
        data-testid="upload-modal-backdrop"
        onClick={onClose}
      />

      <div
        className="upload-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={noticeId}
      >
        <div className="upload-modal__header">
          <h2 id={titleId} className="upload-modal__title">
            내 파일 올리기
          </h2>
          <button
            ref={closeButtonRef}
            type="button"
            className="upload-modal__close"
            aria-label="파일 업로드 창 닫기"
            onClick={onClose}
          >
            닫기
          </button>
        </div>

        <form className="upload-modal__form" onSubmit={handleSubmit}>
          <div id={noticeId} className="upload-modal__notice">
            <p className="upload-modal__notice-text">
              회사 실무 로그나 개인정보가 담긴 파일은 올리지 마세요. 업로드한 파일은 분석 직후 삭제됩니다.
            </p>
            <div className="upload-modal__privacy-row">
              <a
                href="#privacy-policy"
                className="upload-modal__privacy-link"
                aria-disabled="true"
                onClick={(event) => {
                  event.preventDefault();
                  setShowPrivacyNote((prev) => !prev);
                }}
              >
                개인정보처리방침
              </a>
              <span className="upload-modal__quiet-tag">준비 중</span>
            </div>
            {showPrivacyNote && (
              <p className="upload-modal__privacy-note" role="status">
                개인정보처리방침 페이지는 정식 배포 시 연결될 예정입니다. 업로드한 파일은 분석 직후 서버에서 즉시 삭제됩니다.
              </p>
            )}
          </div>

          <div className="upload-modal__field">
            <label className="upload-modal__label" htmlFor={logInputId}>
              로그 파일 (최대 1개: auth.log, access.log, .evtx, .log, .txt)
            </label>
            <div className="upload-modal__file-row">
              <input
                ref={logInputRef}
                id={logInputId}
                type="file"
                className="upload-modal__file-input upload-modal__file-input--hidden"
                accept=".log,.txt,.evtx"
                tabIndex={-1}
                aria-hidden="true"
                disabled={submitting}
                onChange={handleLogFileChange}
              />
              <button
                type="button"
                className="upload-modal__btn"
                disabled={submitting}
                onClick={() => logInputRef.current?.click()}
              >
                파일 선택
              </button>
              <span className="upload-modal__file-name mono">
                {logFile ? logFile.name : "선택되지 않음"}
              </span>
            </div>
            {logFile && (
              <div className="upload-modal__selected">
                <span className="upload-modal__selected-name mono">
                  {logFile.name}
                </span>
                <span className="upload-modal__selected-size mono">
                  {formatBytes(logFile.size)}
                </span>
                <button
                  type="button"
                  className="upload-modal__clear-btn"
                  disabled={submitting}
                  onClick={clearLogFile}
                >
                  제거
                </button>
              </div>
            )}
          </div>

          <div className="upload-modal__field">
            <label className="upload-modal__label" htmlFor={logTypeId}>
              로그 종류
            </label>
            <select
              id={logTypeId}
              className="upload-modal__select mono"
              value={logType}
              disabled={submitting}
              onChange={(event) => setLogType(event.target.value as UploadLogType)}
            >
              <option value="sshd">sshd (auth.log)</option>
              <option value="access">access (access.log)</option>
              <option value="evtx">evtx (Windows .evtx)</option>
            </select>
          </div>

          <div className="upload-modal__field">
            <label className="upload-modal__label" htmlFor={packetInputId}>
              패킷 파일 (최대 1개: .pcap, .pcapng)
            </label>
            <div className="upload-modal__file-row">
              <input
                ref={packetInputRef}
                id={packetInputId}
                type="file"
                className="upload-modal__file-input upload-modal__file-input--hidden"
                accept=".pcap,.pcapng"
                tabIndex={-1}
                aria-hidden="true"
                disabled={submitting}
                onChange={handlePacketFileChange}
              />
              <button
                type="button"
                className="upload-modal__btn"
                disabled={submitting}
                onClick={() => packetInputRef.current?.click()}
              >
                파일 선택
              </button>
              <span className="upload-modal__file-name mono">
                {packetFile ? packetFile.name : "선택되지 않음"}
              </span>
            </div>
            {packetFile && (
              <div className="upload-modal__selected">
                <span className="upload-modal__selected-name mono">
                  {packetFile.name}
                </span>
                <span className="upload-modal__selected-size mono">
                  {formatBytes(packetFile.size)}
                </span>
                <button
                  type="button"
                  className="upload-modal__clear-btn"
                  disabled={submitting}
                  onClick={clearPacketFile}
                >
                  제거
                </button>
              </div>
            )}
          </div>

          <div className="upload-modal__size-row">
            <span>선택한 파일 합계</span>
            <span
              className={`mono${isOverLimit ? " upload-modal__size-over" : ""}`}
            >
              {formatBytes(totalBytes)} / 10.00 MB
            </span>
          </div>

          {isOverLimit && (
            <p className="upload-modal__error" role="alert">
              선택한 파일 합계 크기가 10MB 제한을 초과했습니다. 10MB 이하 파일만 올릴 수 있습니다.
            </p>
          )}

          {serverError && !isOverLimit && (
            <p className="upload-modal__error" role="alert">
              {serverError}
            </p>
          )}

          <div className="upload-modal__actions">
            <button
              type="button"
              className="upload-modal__btn"
              onClick={onClose}
            >
              취소
            </button>
            <button
              type="submit"
              className="upload-modal__btn upload-modal__btn--primary"
              disabled={!canSubmit}
            >
              {submitting ? "분석 중..." : "업로드 후 분석"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default UploadModal;
