export type VerdictType = "후속 성공 없음" | "침해 의심 (성공 확인)" | "추가 확인 필요";
export type SegmentKind = "all" | "log" | "packet" | "conversation";

export interface ScenarioItem {
  id: string;
  title: string;
  stages: string[];
  log_file: string | null;
  packet_file: string | null;
  line_count: number;
  packet_count: number;
  alert_count: number;
  ips: string[];
}

export interface RecordItem {
  record_id: string;
  source: "log" | "packet";
  line_number: number;
  kind: string;
  fields: Record<string, string | null>;
  raw: string;
}

export interface AlertItem {
  alert_id: string;
  rule_id: string;
  track_value: string;
  level: string;
  category: string;
  msg: string;
  evidence: number[];
  confidence: string;
  confidence_reason: string;
  why: string;
  next_steps: string;
  wireshark_filter: string;
  caution: string;
  suricata_example: string;
  verdict: VerdictType;
  verdict_evidence: number[];
  verdict_reason: string;
}

export interface ConversationItem {
  uid: string;
  protocol: string;
  service: string;
  stream: number | null;
  a: string;
  b: string;
  start: string | null;
  duration: number;
  packets: number;
  bytes: number;
  state: string;
  history: string;
  packet_numbers: number[];
}

export interface TimelineItem {
  source: "log" | "packet";
  number: number;
  when: string | null;
}

export interface AnalyzeSummary {
  log_count: number;
  packet_count: number;
  alert_count: number;
  conversation_count: number;
  unparsed_count: number;
}

export interface AnalyzeResponse {
  scenario_id: string | null;
  log_name: string | null;
  packet_name: string | null;
  records: RecordItem[];
  alerts: AlertItem[];
  conversations: ConversationItem[];
  timeline: TimelineItem[];
  summary: AnalyzeSummary;
}

export interface DissectPiece {
  number: number;
  label: string;
  text: string;
  explanation: string;
}

export interface LayerHelpItem {
  id: string;
  name: string;
  order: number;
  text: string;
}

export interface DissectResponse {
  record: {
    line_number: number;
    kind: string;
    fields: Record<string, string | null>;
    raw: string;
  };
  pieces: DissectPiece[];
  layer_help?: {
    layers: LayerHelpItem[];
    current: string | null;
    present: string[];
    layer_labels: Record<string, string>;
    notes: string[];
  };
}

export interface UnifiedEvent {
  record: RecordItem;
  when: string | null;
  timestampMs: number | null;
  isEvidence: boolean;
}

export interface MainViewProps {
  events: UnifiedEvent[];
  conversations: ConversationItem[];
  segment: SegmentKind;
  onSegmentChange: (segment: SegmentKind) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  activeChips: string[];
  onRemoveChip: (chip: string) => void;
  selectedRecordId: string | null;
  onSelectRecord: (record: RecordItem) => void;
  selectedAlert: AlertItem | null;
}

export interface TimelineBarProps {
  events: UnifiedEvent[];
  selectedBucketIndex: number | null;
  onSelectBucket: (index: number | null) => void;
}

export interface EventTableProps {
  events: UnifiedEvent[];
  conversations: ConversationItem[];
  segment: SegmentKind;
  selectedRecordId: string | null;
  onSelectRecord: (record: RecordItem) => void;
}

export interface InspectorProps {
  selectedRecord: RecordItem | null;
  dissect: DissectResponse | null;
  loading: boolean;
  error: string | null;
}
