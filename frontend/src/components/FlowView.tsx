import type { CSSProperties } from "react";
import type { AlertItem, RecordItem } from "../types/api";
import { trafficView } from "../utils/traffic";

interface Props {
  alert: AlertItem | null;
  selectedRecord: RecordItem | null;
}

const box: CSSProperties = {
  border: "1px solid #2a303a",
  borderRadius: "6px",
  backgroundColor: "#0f1115",
  padding: "8px 10px",
  display: "flex",
  flexDirection: "column",
  gap: "6px",
  flexShrink: 0,
};

const node: CSSProperties = {
  minWidth: 0,
  padding: "6px 8px",
  border: "1px solid #2a303a",
  borderRadius: "6px",
  backgroundColor: "#161a20",
  fontSize: "11px",
  color: "#e5e7eb",
};

const label: CSSProperties = {
  display: "block",
  fontSize: "10px",
  color: "#9ca3af",
  marginBottom: "2px",
};

export function FlowView({ alert, selectedRecord }: Props) {
  const t = selectedRecord ? trafficView(selectedRecord) : null;
  const src = t?.srcIp ?? alert?.track_value ?? "-";
  const dstLabel = t ? (t.dstPort ? `${t.dstIp}:${t.dstPort}` : t.dstIp) : "-";
  const verdict = alert?.verdict ?? "선택된 경고 없음";

  return (
    <div style={box} aria-label="사건 흐름도">
      <div style={{ fontSize: "11px", color: "#9ca3af" }}>사건 흐름도</div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 18px 1fr 18px 1fr", alignItems: "stretch", gap: "4px" }}>
        <div style={node}>
          <span style={label}>출발지 IP</span>
          <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", wordBreak: "break-all" }}>{src}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "center", color: "#9ca3af", fontSize: "12px" }}>{"->"}</div>
        <div style={node}>
          <span style={label}>대상 / 포트</span>
          <span className="mono" style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace", wordBreak: "break-all" }}>{dstLabel}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "center", color: "#9ca3af", fontSize: "12px" }}>{"->"}</div>
        <div style={node}>
          <span style={label}>판정</span>
          <span style={{ wordBreak: "keep-all" }}>
            <span style={{ color: "#9ca3af" }}>결과 </span>
            {verdict}
          </span>
        </div>
      </div>
    </div>
  );
}
