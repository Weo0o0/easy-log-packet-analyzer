import type { ScenarioItem, TimeSettings } from "../types/api";
import { ExportMenu } from "./ExportMenu";
import { TimeSettingsPopover } from "./TimeSettingsPopover";

export const UPLOADED_SCENARIO_VALUE = "__uploaded__";
export const PRO_SCENARIO_PACK_VALUE = "__pro_scenario_pack__";

export interface TopBarProps {
  scenarios: ScenarioItem[];
  currentScenarioId: string;
  uploadedLabel?: string | null;
  loading: boolean;
  onScenarioChange: (scenarioId: string) => void;
  onOpenUpload?: () => void;
  timeSettings?: TimeSettings;
  onApplyTimeSettings?: (next: TimeSettings) => void;
  tutorEnabled?: boolean;
  onToggleTutor?: () => void;
  onOpenGlossary?: () => void;
  exportDisabled?: boolean;
  exportBusy?: boolean;
  onExportCsv?: () => void;
  onExportNote?: () => void;
}

const DEFAULT_TIME_SETTINGS: TimeSettings = {
  log_tz: "Asia/Seoul",
  sshd_year: null,
  window_seconds: 5,
};

export function TopBar({
  scenarios,
  currentScenarioId,
  uploadedLabel = null,
  loading,
  onScenarioChange,
  onOpenUpload,
  timeSettings = DEFAULT_TIME_SETTINGS,
  onApplyTimeSettings,
  tutorEnabled = true,
  onToggleTutor,
  onOpenGlossary,
  exportDisabled = false,
  exportBusy = false,
  onExportCsv,
  onExportNote,
}: TopBarProps) {
  const isUploaded =
    currentScenarioId === UPLOADED_SCENARIO_VALUE && Boolean(uploadedLabel);
  const hasCurrentOption =
    isUploaded || scenarios.some((s) => s.id === currentScenarioId);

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
            disabled={loading && scenarios.length === 0 && !isUploaded}
            onChange={(event) => {
              const next = event.target.value;
              if (
                next === PRO_SCENARIO_PACK_VALUE ||
                next === UPLOADED_SCENARIO_VALUE
              ) {
                return;
              }
              onScenarioChange(next);
            }}
          >
            {isUploaded && uploadedLabel && (
              <option value={UPLOADED_SCENARIO_VALUE}>{uploadedLabel}</option>
            )}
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
            <option value={PRO_SCENARIO_PACK_VALUE} disabled>
              실전 시나리오 팩 (준비 중)
            </option>
          </select>
        </label>
      </div>

      <nav className="topbar__actions" aria-label="콘솔 기능">
        <button
          type="button"
          className="topbar__btn"
          onClick={onOpenUpload}
        >
          내 파일 올리기
        </button>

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

        <ExportMenu
          disabled={exportDisabled || loading}
          busy={exportBusy}
          onExportCsv={onExportCsv}
          onExportNote={onExportNote}
        />
      </nav>
    </header>
  );
}

export default TopBar;
