import type { AlertItem, ScenarioItem, VerdictType } from "../types/api";

export interface LeftRailProps {
  alerts: AlertItem[];
  selectedAlertId: string | null;
  onSelectAlert: (alert: AlertItem) => void;
  scenarios: ScenarioItem[];
  currentScenarioId: string;
  onSelectScenario: (scenarioId: string) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
}

function severityDotClass(level: string): string {
  if (level === "높음") return "status-dot status-dot--danger";
  if (level === "중간") return "status-dot status-dot--warn";
  if (level === "낮음") return "status-dot status-dot--ok";
  return "status-dot status-dot--neutral";
}

function verdictDotClass(verdict: VerdictType): string {
  if (verdict === "침해 의심 (성공 확인)") return "status-dot status-dot--danger";
  if (verdict === "추가 확인 필요") return "status-dot status-dot--warn";
  if (verdict === "후속 성공 없음") return "status-dot status-dot--ok";
  return "status-dot status-dot--neutral";
}

export function LeftRail({
  alerts,
  selectedAlertId,
  onSelectAlert,
  scenarios,
  currentScenarioId,
  onSelectScenario,
  collapsed,
  onToggleCollapse,
}: LeftRailProps) {
  if (collapsed) {
    return (
      <aside
        className="left-rail left-rail--collapsed"
        aria-label="경고 및 시나리오 패널"
      >
        <button
          type="button"
          className="left-rail__toggle"
          aria-expanded={false}
          aria-label="좌측 패널 펼치기"
          onClick={onToggleCollapse}
        >
          열기
        </button>
      </aside>
    );
  }

  return (
    <aside className="left-rail" aria-label="경고 및 시나리오 패널">
      <div className="left-rail__header">
        <h2 className="left-rail__title">탐지 및 시나리오</h2>
        <button
          type="button"
          className="left-rail__toggle"
          aria-expanded={true}
          aria-label="좌측 패널 접기"
          onClick={onToggleCollapse}
        >
          접기
        </button>
      </div>

      <div className="left-rail__content">
        <section className="rail-section" aria-label="경고 큐">
          <h3 className="rail-section__heading">
            <span>경고 큐</span>
            <span className="mono">{alerts.length}</span>
          </h3>

          {alerts.length === 0 ? (
            <p className="rail-empty">탐지된 경고가 없습니다.</p>
          ) : (
            <ul className="rail-list">
              {alerts.map((alert) => {
                const isSelected = alert.alert_id === selectedAlertId;
                return (
                  <li key={alert.alert_id}>
                    <button
                      type="button"
                      className={
                        isSelected
                          ? "alert-card alert-card--selected"
                          : "alert-card"
                      }
                      aria-pressed={isSelected}
                      onClick={() => onSelectAlert(alert)}
                    >
                      <div className="alert-card__meta">
                        <span className="alert-card__severity">
                          <span
                            className={severityDotClass(alert.level)}
                            aria-hidden="true"
                          />
                          <span>{alert.level}</span>
                        </span>
                        <span className="alert-card__count mono">
                          근거 {alert.evidence.length}건
                        </span>
                      </div>

                      <p className="alert-card__title">{alert.msg}</p>

                      <span className="verdict-badge">
                        <span
                          className={verdictDotClass(alert.verdict)}
                          aria-hidden="true"
                        />
                        <span>{alert.verdict}</span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className="rail-section" aria-label="시나리오 목록">
          <h3 className="rail-section__heading">
            <span>시나리오 목록</span>
            <span className="mono">{scenarios.length}</span>
          </h3>

          {scenarios.length === 0 ? (
            <p className="rail-empty">불러온 시나리오가 없습니다.</p>
          ) : (
            <ul className="rail-list">
              {scenarios.map((scenario) => {
                const isActive = scenario.id === currentScenarioId;
                return (
                  <li key={scenario.id}>
                    <button
                      type="button"
                      className={
                        isActive
                          ? "scenario-item scenario-item--active"
                          : "scenario-item"
                      }
                      aria-current={isActive ? "true" : undefined}
                      onClick={() => onSelectScenario(scenario.id)}
                    >
                      <span className="scenario-item__title">
                        {scenario.title}
                      </span>
                      <span className="scenario-item__stats mono">
                        로그 {scenario.line_count} / 패킷 {scenario.packet_count} / 경고{" "}
                        {scenario.alert_count}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>
    </aside>
  );
}

export default LeftRail;
