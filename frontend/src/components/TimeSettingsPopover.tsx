import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { TimeSettings } from "../types/api";

export interface TimeSettingsPopoverProps {
  settings: TimeSettings;
  disabled?: boolean;
  onApply: (next: TimeSettings) => void;
}

const DEFAULT_SETTINGS: TimeSettings = {
  log_tz: "Asia/Seoul",
  sshd_year: null,
  window_seconds: 5,
};

const TZ_OPTIONS = [
  "Asia/Seoul",
  "UTC",
  "Asia/Tokyo",
  "America/New_York",
  "America/Los_Angeles",
  "Europe/London",
] as const;

export function TimeSettingsPopover({
  settings,
  disabled = false,
  onApply,
}: TimeSettingsPopoverProps) {
  const [open, setOpen] = useState(false);
  const [logTz, setLogTz] = useState(settings.log_tz);
  const [sshdYearText, setSshdYearText] = useState(
    settings.sshd_year !== null ? String(settings.sshd_year) : "",
  );
  const [windowText, setWindowText] = useState(String(settings.window_seconds));
  const [validationError, setValidationError] = useState<string | null>(null);

  const wrapRef = useRef<HTMLDivElement | null>(null);
  const currentYear = new Date().getFullYear();

  useEffect(() => {
    if (!open) return;
    setLogTz(settings.log_tz);
    setSshdYearText(settings.sshd_year !== null ? String(settings.sshd_year) : "");
    setWindowText(String(settings.window_seconds));
    setValidationError(null);
  }, [open, settings]);

  useEffect(() => {
    if (!open) return;

    const handleMouseDown = (event: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  const tzOptions = TZ_OPTIONS.includes(logTz as (typeof TZ_OPTIONS)[number])
    ? TZ_OPTIONS
    : [logTz, ...TZ_OPTIONS];

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();

    const trimmedYear = sshdYearText.trim();
    let parsedYear: number | null = null;
    if (trimmedYear !== "") {
      if (!/^\d{4}$/.test(trimmedYear)) {
        setValidationError("sshd 연도는 1970~2100 사이 4자리 숫자이거나 비워 두세요.");
        return;
      }
      const numYear = Number(trimmedYear);
      if (numYear < 1970 || numYear > 2100) {
        setValidationError("sshd 연도는 1970~2100 사이여야 합니다.");
        return;
      }
      parsedYear = numYear;
    }

    const parsedWindow = Number(windowText.trim());
    if (!Number.isInteger(parsedWindow) || parsedWindow < 1 || parsedWindow > 60) {
      setValidationError("앞뒤 초(window_seconds)는 1~60 사이 정수여야 합니다.");
      return;
    }

    setValidationError(null);
    onApply({
      log_tz: logTz,
      sshd_year: parsedYear,
      window_seconds: parsedWindow,
    });
    setOpen(false);
  };

  const handleReset = () => {
    setLogTz(DEFAULT_SETTINGS.log_tz);
    setSshdYearText("");
    setWindowText(String(DEFAULT_SETTINGS.window_seconds));
    setValidationError(null);
  };

  return (
    <div className="time-popover-wrap" ref={wrapRef}>
      <button
        type="button"
        className={`topbar__btn${open ? " topbar__btn--active" : ""}`}
        disabled={disabled}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-controls="time-settings-dialog"
        onClick={() => setOpen((prev) => !prev)}
      >
        <span>시간 설정</span>
        <span className="topbar__badge mono">±{settings.window_seconds}s</span>
      </button>

      {open && (
        <div
          id="time-settings-dialog"
          className="time-popover"
          role="dialog"
          aria-label="시간 설정"
        >
          <div className="time-popover__header">
            <h2 className="time-popover__title">시간 설정</h2>
            <button
              type="button"
              className="time-popover__close"
              aria-label="시간 설정 닫기"
              onClick={() => setOpen(false)}
            >
              닫기
            </button>
          </div>

          <form className="time-popover__form" onSubmit={handleSubmit}>
            <label className="time-popover__field" htmlFor="time-setting-tz">
              <span className="time-popover__label">로그 시간대 (log_tz)</span>
              <select
                id="time-setting-tz"
                className="time-popover__select mono"
                value={logTz}
                onChange={(event) => setLogTz(event.target.value)}
              >
                {tzOptions.map((tz) => (
                  <option key={tz} value={tz}>
                    {tz}
                  </option>
                ))}
              </select>
            </label>

            <label className="time-popover__field" htmlFor="time-setting-year">
              <span className="time-popover__label">sshd 연도 (비우면 자동)</span>
              <input
                id="time-setting-year"
                type="number"
                inputMode="numeric"
                min={1970}
                max={2100}
                step={1}
                className="time-popover__input mono"
                placeholder={`자동 (현재 ${currentYear})`}
                value={sshdYearText}
                onChange={(event) => setSshdYearText(event.target.value)}
              />
            </label>

            <label className="time-popover__field" htmlFor="time-setting-window">
              <span className="time-popover__label">앞뒤 초 (window_seconds, 1~60)</span>
              <input
                id="time-setting-window"
                type="number"
                inputMode="numeric"
                min={1}
                max={60}
                step={1}
                className="time-popover__input mono"
                value={windowText}
                onChange={(event) => setWindowText(event.target.value)}
              />
            </label>

            {validationError && (
              <p className="time-popover__error" role="alert">
                {validationError}
              </p>
            )}

            <div className="time-popover__actions">
              <button
                type="button"
                className="time-popover__btn"
                onClick={handleReset}
              >
                기본값
              </button>
              <div className="time-popover__actions-right">
                <button
                  type="button"
                  className="time-popover__btn"
                  onClick={() => setOpen(false)}
                >
                  취소
                </button>
                <button
                  type="submit"
                  className="time-popover__btn time-popover__btn--primary"
                >
                  적용
                </button>
              </div>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

export default TimeSettingsPopover;
