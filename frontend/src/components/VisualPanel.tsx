import { useState } from "react";
import type { CSSProperties, ReactNode } from "react";

type TabId = "relation" | "heatmap" | "sequence";

interface Props {
  relation: ReactNode;
  heatmap: ReactNode;
  sequence: ReactNode;
}

const TABS: ReadonlyArray<{ id: TabId; label: string }> = [
  { id: "relation", label: "통신 관계도" },
  { id: "heatmap", label: "히트맵" },
  { id: "sequence", label: "대화 흐름도" },
];

const panelStyle: CSSProperties = {
  flexShrink: 0,
  backgroundColor: "#161a20",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  padding: "8px 10px",
  display: "flex",
  flexDirection: "column",
  gap: "8px",
  wordBreak: "keep-all",
};

export function VisualPanel({ relation, heatmap, sequence }: Props) {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<TabId>("relation");

  return (
    <section style={panelStyle} aria-label="시각화 패널">
      <div style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "11px", color: "#9ca3af", flexWrap: "wrap" }}>
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-controls="visual-panel-body"
          style={{
            padding: "2px 8px",
            fontSize: "11px",
            color: "#e5e7eb",
            backgroundColor: "#1c2129",
            border: "1px solid #2a303a",
            borderRadius: "6px",
            cursor: "pointer",
          }}
        >
          {open ? "시각화 접기" : "시각화 펼치기"}
        </button>
        <span style={{ color: "#e5e7eb", fontWeight: 600 }}>시각화</span>
        {!open && <span style={{ color: "#6b7280" }}>통신 관계도, 히트맵, 대화 흐름도를 탭으로 확인합니다.</span>}
        {open && (
          <div role="tablist" aria-label="시각화 종류" style={{ display: "inline-flex", gap: "2px", padding: "2px", backgroundColor: "#0f1115", border: "1px solid #2a303a", borderRadius: "6px" }}>
            {TABS.map((t) => {
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  aria-controls={`visual-tab-${t.id}`}
                  onClick={() => setTab(t.id)}
                  style={{
                    height: "24px",
                    padding: "0 10px",
                    fontSize: "11px",
                    fontWeight: active ? 600 : 400,
                    color: active ? "#ffffff" : "#9ca3af",
                    backgroundColor: active ? "#3b82f6" : "transparent",
                    border: "1px solid transparent",
                    borderRadius: "4px",
                    cursor: "pointer",
                  }}
                >
                  {t.label}
                </button>
              );
            })}
          </div>
        )}
      </div>

      {open && (
        <div
          id="visual-panel-body"
          style={{ maxHeight: "220px", overflow: "auto", minHeight: 0 }}
        >
          <div id="visual-tab-relation" role="tabpanel" hidden={tab !== "relation"}>
            {tab === "relation" ? relation : null}
          </div>
          <div id="visual-tab-heatmap" role="tabpanel" hidden={tab !== "heatmap"}>
            {tab === "heatmap" ? heatmap : null}
          </div>
          <div id="visual-tab-sequence" role="tabpanel" hidden={tab !== "sequence"}>
            {tab === "sequence" ? sequence : null}
          </div>
        </div>
      )}
    </section>
  );
}

export default VisualPanel;
