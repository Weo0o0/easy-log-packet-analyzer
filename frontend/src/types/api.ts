export type VerdictType = "후속 성공 없음" | "침해 의심 (성공 확인)" | "추가 확인 필요";
export type SegmentKind = "all" | "log" | "packet" | "conversation";
export type UploadLogType = "sshd" | "access" | "evtx";
export type UnsupportedLogReasonCode = "empty" | "binary" | "missing_timestamp" | "format_mismatch";

export interface UnsupportedLogNotice {
  reason_code: UnsupportedLogReasonCode;
  reason: string;
  preview_lines: string[];
  preview_truncated: boolean;
  log_name: string;
}

export interface ExportCsvPayload {
  scenario_id?: string | null;
  source?: "log" | "packet" | "conversation";
  columns?: string[];
  rows?: Array<Record<string, string | number | null>>;
}

export interface ExportNoteAlert {
  rule_id?: string;
  track_value?: string;
  level?: string;
  category?: string;
  msg: string;
  evidence?: number[];
  confidence?: string;
  confidence_reason?: string;
}

export interface ExportNotePayload {
  scenario_id?: string | null;
  file_names?: string[];
  alerts?: ExportNoteAlert[];
  filters?: string[];
  terms?: string[];
}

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
  unsupported_log?: UnsupportedLogNotice | null;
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

export interface TimeSettings {
  log_tz: string;
  sshd_year: number | null;
  window_seconds: number;
}

export interface EvidenceStep {
  index: number;
  total: number;
  when: string | null;
  when_text: string;
  number: number;
  summary: string;
  explanation: string;
  related_packets: number[];
  chain: string[];
}

export interface EvidenceResponse {
  alert: AlertItem;
  steps: EvidenceStep[];
}

export interface GlossaryEntry {
  뜻: string;
  분류: string;
  비유: string;
}

export type GlossaryMap = Record<string, GlossaryEntry>;

export interface QueryFilterCondition {
  field: string;
  op?: string;
  value: string;
}

export type QueryFilterCond = QueryFilterCondition;

export type QueryTranslateRecord = Pick<
  RecordItem,
  "line_number" | "kind" | "fields" | "raw"
>;

export interface QueryTranslateRequest {
  filters?: QueryFilterCondition[];
  filename?: string | null;
  selected_alert?: AlertItem | null;
  selected_record?: RecordItem | QueryTranslateRecord | null;
}

export interface QueryTranslateResponse {
  wireshark: string | null;
  tshark: string | null;
  awk: string | null;
  suricata: string | null;
  reason: string | null;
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
  evidenceSteps?: EvidenceStep[];
  evidenceIndex?: number;
  evidenceLoading?: boolean;
  onEvidencePrev?: () => void;
  onEvidenceNext?: () => void;
  onEvidenceJump?: (index: number) => void;
  highlightedRecordId?: string | null;
  scrollRequestKey?: number;
  glossary?: GlossaryMap;
  timeZone: string;
}

export interface TimelineBarProps {
  events: UnifiedEvent[];
  selectedBucketIndex: number | null;
  onSelectBucket: (index: number | null) => void;
  timeZone: string;
}

export interface EventTableProps {
  events: UnifiedEvent[];
  conversations: ConversationItem[];
  segment: SegmentKind;
  selectedRecordId: string | null;
  onSelectRecord: (record: RecordItem) => void;
  highlightedRecordId?: string | null;
  scrollRequestKey?: number;
  glossary?: GlossaryMap;
  timeZone: string;
}

export interface InspectorProps {
  selectedRecord: RecordItem | null;
  selectedEvent?: UnifiedEvent | null;
  selectedAlert?: AlertItem | null;
  dissect: DissectResponse | null;
  loading: boolean;
  error: string | null;
  windowSeconds?: number;
  timeZone?: string;
  tutorEnabled?: boolean;
  onPivotIp?: (ip: string) => void;
  onPivotWindow?: (event: UnifiedEvent) => void;
  onPivotFollowup?: (record: RecordItem) => void;
  pivotFeedback?: string | null;
  glossary?: GlossaryMap;
  filters?: QueryFilterCond[];
  filename?: string | null;
}
