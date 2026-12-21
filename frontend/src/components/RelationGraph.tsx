import { useMemo } from "react";
import type { CSSProperties } from "react";
import type { AlertItem, UnifiedEvent } from "../types/api";
import { buildRelationGraph, type RelationEdge, type RelationNode } from "../utils/visualGraphs";

interface Props {
  events: UnifiedEvent[];
  alerts: AlertItem[];
  selectedKey: string | null;
  onSelect: (next: { key: string; node?: RelationNode; edge?: RelationEdge } | null) => void;
}

const MONO = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

const wrap: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: "8px",
  minHeight: 0,
};

function severityColor(severity: "normal" | "fail" | "suspect"): string {
  if (severity === "suspect") return "#ef4444";
  if (severity === "fail") return "#f59e0b";
  return "#6b7280";
}

function nodeStroke(node: RelationNode, selected: boolean): string {
  if (selected) return "#3b82f6";
  if (String(node.suspect) === "suspect") return "#ef4444";
  if (String(node.suspect) === "fail") return "#f59e0b";
  return "#4b5563";
}

function nodeLabel(node: RelationNode): string {
  return node.id.replace(/^(src|dst):/, "");
}

export function RelationGraph({ events, alerts, selectedKey, onSelect }: Props) {
  const graph = useMemo(() => buildRelationGraph(events, alerts), [events, alerts]);

  const leftX = 20;
  const rightX = 420;
  const nodeW = 150;
  const nodeH = 26;
  const rowH = 34;
  const top = 16;
  const height = Math.max(90, top + Math.max(graph.nodes.filter((n) => n.role === "src").length, graph.nodes.filter((n) => n.role === "dst").length) * rowH + 12);

  const srcNodes = graph.nodes.filter((n) => n.role === "src");
  const dstNodes = graph.nodes.filter((n) => n.role === "dst");
  const yOf = (nodes: RelationNode[], id: string): number => {
    const idx = nodes.findIndex((n) => n.id === id);
    return top + (idx >= 0 ? idx : 0) * rowH + nodeH / 2;
  };

  const maxCount = graph.edges.reduce((m, e) => Math.max(m, e.count), 1);

  return (
    <div style={wrap} aria-label="통신 관계도">
      <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "11px", color: "#9ca3af", flexWrap: "wrap" }}>
        <span style={{ color: "#e5e7eb", fontWeight: 600 }}>통신 관계도</span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}><span style={{ width: 10, height: 2, backgroundColor: "#6b7280", display: "inline-block" }} />정상</span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}><span style={{ width: 10, height: 2, backgroundColor: "#f59e0b", display: "inline-block" }} />실패/스캔</span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}><span style={{ width: 10, height: 2, backgroundColor: "#ef4444", display: "inline-block" }} />침해 의심</span>
        {selectedKey && (
          <button
            type="button"
            onClick={() => onSelect(null)}
            style={{ padding: "2px 8px", fontSize: "11px", color: "#e5e7eb", backgroundColor: "#0f1115", border: "1px solid #2a303a", borderRadius: "6px", cursor: "pointer" }}
          >
            관계도 필터 해제
          </button>
        )}
      </div>

      {graph.edges.length === 0 ? (
        <div style={{ padding: "16px", fontSize: "12px", color: "#6b7280", textAlign: "center", border: "1px solid #2a303a", borderRadius: "6px", backgroundColor: "#0f1115" }}>
          표시할 통신 관계가 없습니다.
        </div>
      ) : (
        <div style={{ border: "1px solid #2a303a", borderRadius: "6px", backgroundColor: "#0f1115", overflow: "auto" }}>
          <svg width="100%" viewBox={`0 0 600 ${height}`} role="img" aria-label="출발지와 대상 간 통신 관계도" style={{ display: "block", minWidth: "520px", minHeight: `${height}px` }}>
            <defs>
              <marker id="rg-arrow-normal" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                <path d="M0,0 L8,3 L0,6 Z" fill="#6b7280" />
              </marker>
              <marker id="rg-arrow-fail" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                <path d="M0,0 L8,3 L0,6 Z" fill="#f59e0b" />
              </marker>
              <marker id="rg-arrow-suspect" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
                <path d="M0,0 L8,3 L0,6 Z" fill="#ef4444" />
              </marker>
            </defs>

            <text x={leftX} y={12} fill="#9ca3af" fontSize="10">출발지 IP</text>
            <text x={rightX} y={12} fill="#9ca3af" fontSize="10">대상</text>

            {graph.edges.map((edge) => {
              const y1 = yOf(srcNodes, `src:${edge.srcIp}`);
              const y2 = yOf(dstNodes, `dst:${edge.dstLabel}`);
              const active = selectedKey === edge.key;
              const color = severityColor(edge.severity);
              const strokeWidth = 1 + (edge.count / maxCount) * 3;
              const marker = edge.severity === "suspect" ? "url(#rg-arrow-suspect)" : edge.severity === "fail" ? "url(#rg-arrow-fail)" : "url(#rg-arrow-normal)";
              const midY = (y1 + y2) / 2;
              return (
                <g key={edge.key}>
                  <line
                    x1={leftX + nodeW}
                    y1={y1}
                    x2={rightX - 6}
                    y2={y2}
                    stroke={color}
                    strokeWidth={strokeWidth}
                    markerEnd={marker}
                    opacity={active || selectedKey === null ? 0.95 : 0.25}
                  />
                  <text x={300} y={midY - 4} textAnchor="middle" fill={active ? "#e5e7eb" : "#9ca3af"} fontSize="9" fontFamily={MONO}>
                    {edge.ports[0] ?? "-"} · {edge.count}건
                  </text>
                  <rect
                    x={220}
                    y={midY - 14}
                    width={160}
                    height={18}
                    fill="transparent"
                    style={{ cursor: "pointer" }}
                    onClick={() => onSelect(active ? null : { key: edge.key, edge })}
                  >
                    <title>{edge.srcIp} {"->"} {edge.dstLabel} ({edge.count}건)</title>
                  </rect>
                </g>
              );
            })}

            {srcNodes.map((node, i) => {
              const y = top + i * rowH;
              const id = node.id;
              const active = selectedKey === id;
              return (
                <g key={id} onClick={() => onSelect(active ? null : { key: id, node })} style={{ cursor: "pointer" }}>
                  <rect x={leftX} y={y} width={nodeW} height={nodeH} rx={4} fill="#161a20" stroke={nodeStroke(node, active)} strokeWidth={active ? 1.5 : 1} />
                  <text x={leftX + 8} y={y + 16} fill="#e5e7eb" fontSize="10" fontFamily={MONO}>{nodeLabel(node)}</text>
                  <title>{nodeLabel(node)} ({node.count}건)</title>
                </g>
              );
            })}

            {dstNodes.map((node, i) => {
              const y = top + i * rowH;
              const id = node.id;
              const active = selectedKey === id;
              return (
                <g key={id} onClick={() => onSelect(active ? null : { key: id, node })} style={{ cursor: "pointer" }}>
                  <rect x={rightX} y={y} width={nodeW} height={nodeH} rx={4} fill="#161a20" stroke={nodeStroke(node, active)} strokeWidth={active ? 1.5 : 1} />
                  <text x={rightX + 8} y={y + 16} fill="#e5e7eb" fontSize="10" fontFamily={MONO}>{nodeLabel(node)}</text>
                  <title>{nodeLabel(node)} ({node.count}건)</title>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </div>
  );
}

export default RelationGraph;
