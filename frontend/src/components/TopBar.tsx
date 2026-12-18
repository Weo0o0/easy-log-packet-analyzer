import type { ScenarioItem } from "../types/api";

export interface TopBarProps {
  scenarios: ScenarioItem[];
  currentScenarioId: string;
  loading: boolean;
  onScenarioChange: (scenarioId: string) => void;
}

const PLANNED_ACTIONS = [
  { id: "time-settings", label: "시간 설정" },
  { id: "tutor-lecture", label: "튜터 해설" },
  { id: "glossary-search", label: "용어 검색" },
  { id: "export", label: "내보내기" },
] as const;

export function TopBar({
  scenarios,
  currentScenarioId,
  loading,
  onScenarioChange,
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

      <nav className="topbar__actions" aria-label="예정된 콘솔 기능">
        {PLANNED_ACTIONS.map((action) => (
          <button
            key={action.id}
            type="button"
            className="topbar__stub-btn"
            disabled
            aria-disabled="true"
            title="PR 3~4에서 제공 예정"
          >
            {action.label}
          </button>
        ))}
      </nav>
    </header>
  );
}

export default TopBar;
