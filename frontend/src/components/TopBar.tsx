import type { ScenarioItem, TimeSettings } from "../types/api";
import { TimeSettingsPopover } from "./TimeSettingsPopover";

export interface TopBarProps {
  scenarios: ScenarioItem[];
  currentScenarioId: string;
  loading: boolean;
  onScenarioChange: (scenarioId: string) => void;
  timeSettings?: TimeSettings;
  onApplyTimeSettings?: (next: TimeSettings) => void;
  tutorEnabled?: boolean;
  onToggleTutor?: () => void;
  onOpenGlossary?: () => void;
}

const DEFAULT_TIME_SETTINGS: TimeSettings = {
  log_tz: "Asia/Seoul",
  sshd_year: null,
  window_seconds: 5,
};

export function TopBar({
  scenarios,
  currentScenarioId,
  loading,
  onScenarioChange,
  timeSettings = DEFAULT_TIME_SETTINGS,
  onApplyTimeSettings,
  tutorEnabled = true,
  onToggleTutor,
  onOpenGlossary,
}: TopBarProps) {
  const hasCurrentOption = scenarios.some((s) => s.id === currentScenarioId);

  return (
    <header className="topbar" role="banner">
      <div className="topbar__left">
        <h1 className="topbar__brand">
          <span className="topbar__brand-mark" aria-hidden="true" />
          <span>ELPA 관제 콘솔</span>
        </h1>

        <label className="topbar__scenario-label" htmlFor="topbar-scenario-select">
          <span>시나리오</span>
          <select
            id="topbar-scenario-select"
            className="topbar__select"
            value={currentScenarioId}
            disabled={loading && scenarios.length === 0}
            onChange={(event) => onScenarioChange(event.target.value)}
          >
            {!hasCurrentOption && (
              <option value={currentScenarioId}>
                {scenarios.length === 0 ? "시나리오 불러오는 중..." : currentScenarioId}
              </option>
            )}
            {scenarios.map((scenario) => (
              <option key={scenario.id} value={scenario.id}>
                {scenario.title}
              </option>
            ))}
          </select>
        </label>
      </div>

      <nav className="topbar__actions" aria-label="콘솔 기능">
        <TimeSettingsPopover
          settings={timeSettings}
          disabled={loading}
          onApply={(next) => onApplyTimeSettings?.(next)}
        />

        <button
          type="button"
          className={`topbar__btn${tutorEnabled ? " topbar__btn--active" : ""}`}
          aria-pressed={tutorEnabled}
          onClick={onToggleTutor}
        >
          <span>튜터 해설</span>
          <span className="topbar__badge mono">{tutorEnabled ? "ON" : "OFF"}</span>
        </button>

        <button
          type="button"
          className="topbar__btn"
          aria-label="용어 검색 (Cmd+K)"
          onClick={onOpenGlossary}
        >
          <span>용어 검색</span>
          <kbd className="topbar__kbd mono">Cmd+K</kbd>
        </button>

        <button
          type="button"
          className="topbar__stub-btn"
          disabled
          aria-disabled="true"
          title="PR 4에서 제공 예정"
        >
          내보내기
        </button>
      </nav>
    </header>
  );
}

export default TopBar;
