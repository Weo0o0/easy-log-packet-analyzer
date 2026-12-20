import type { AlertItem, EvidenceStep } from "../types/api";
import { formatClockInZone } from "../utils/time";

export interface EvidenceNavBarProps {
  alert: AlertItem;
  steps: EvidenceStep[];
  currentIndex: number;
  loading?: boolean;
  onPrev: () => void;
  onNext: () => void;
  timeZone: string;
}

export function EvidenceNavBar({
  alert,
  steps,
  currentIndex,
  loading = false,
  onPrev,
  onNext,
  timeZone,
}: EvidenceNavBarProps) {
  const total = steps.length;
  const clampedIndex =
    total > 0 ? Math.min(Math.max(currentIndex, 0), total - 1) : 0;
  const currentStep = total > 0 ? steps[clampedIndex] : null;
  const displayIndex = total > 0 ? clampedIndex + 1 : 0;

  const canPrev = total > 1 && clampedIndex > 0;
  const canNext = total > 1 && clampedIndex < total - 1;

  const whenText = currentStep
    ? (() => {
        if (currentStep.when) {
          const ms = Date.parse(currentStep.when);
          if (Number.isFinite(ms)) return formatClockInZone(ms, timeZone);
          const m = /T(\d{2}:\d{2}:\d{2})/.exec(currentStep.when);
          if (m) return m[1];
        }
        if (currentStep.when_text && currentStep.when_text !== "시각 정보 없음") {
          const ms = Date.parse(currentStep.when_text);
          if (Number.isFinite(ms)) return formatClockInZone(ms, timeZone);
          return currentStep.when_text;
        }
        return "";
      })()
    : "";
  const summaryText = currentStep
    ? `#${currentStep.number}${whenText ? ` · ${whenText}` : ""} · ${currentStep.explanation || alert.msg}`
    : alert.msg;

  return (
    <div
      className="evidence-nav-bar"
      role="region"
      aria-label="경고 근거 내비게이션"
    >
      <div className="evidence-nav-bar__controls">
        <span className="status-dot status-dot--warn" aria-hidden="true" />
        <span className="evidence-nav-bar__counter mono">
          근거 {displayIndex}/{total}
        </span>
        <button
          type="button"
          className="evidence-nav-bar__btn"
          aria-label="이전 근거"
          disabled={!canPrev}
          onClick={onPrev}
        >
          &lt;
        </button>
        <button
          type="button"
          className="evidence-nav-bar__btn"
          aria-label="다음 근거"
          disabled={!canNext}
          onClick={onNext}
        >
          &gt;
        </button>
      </div>

      <span className="evidence-nav-bar__summary">
        {summaryText}
      </span>

      {loading && (
        <span className="evidence-nav-bar__loading" role="status">
          근거 동기화 중...
        </span>
      )}
    </div>
  );
}

export default EvidenceNavBar;
