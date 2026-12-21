import { vi, describe, it, expect, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../App";
import type {
  AnalyzeResponse,
  DissectResponse,
  GlossaryMap,
  QueryTranslateResponse,
  ScenarioItem,
} from "../types/api";

const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

function jsonResponse(payload: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => payload,
  } as Response;
}

const mockGlossary: GlossaryMap = {
  시간: { 뜻: "레코드가 기록된 시각입니다.", 분류: "열", 비유: "" },
  종류: { 뜻: "로그 이벤트 또는 네트워크 프로토콜입니다.", 분류: "열", 비유: "" },
  상태: { 뜻: "연결의 시작과 종료 상태입니다.", 분류: "열", 비유: "" },
  SF: { 뜻: "연결이 정상적으로 끝난 상태입니다.", 분류: "연결 상태", 비유: "자연스럽게 통화를 끊은 상황" },
  TCP: { 뜻: "순서를 확인하며 보내는 프로토콜입니다.", 분류: "프로토콜", 비유: "등기 우편" },
  sshd: { 뜻: "원격 로그인 서버 프로그램입니다.", 분류: "보안/로그", 비유: "출입문 경비원" },
  사용자: { 뜻: "로그에 기록된 계정 이름입니다.", 분류: "열", 비유: "" },
};

const mockScenarios: ScenarioItem[] = [
  {
    id: "ssh_repeated_fail",
    title: "SSH 로그인 실패",
    stages: ["log", "packet"],
    log_file: "auth.log",
    packet_file: "ssh_repeated_fail.pcap",
    line_count: 2,
    packet_count: 1,
    alert_count: 1,
    ips: ["203.0.113.50"],
  },
];

const mockAnalyze: AnalyzeResponse = {
  scenario_id: "ssh_repeated_fail",
  log_name: "auth.log",
  packet_name: "ssh_repeated_fail.pcap",
  records: [
    {
      record_id: "log:1",
      source: "log",
      line_number: 1,
      kind: "sshd_failed",
      fields: { srcip: "203.0.113.50", user: "root" },
      raw: "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50 TCP SF",
    },
    {
      record_id: "packet:1",
      source: "packet",
      line_number: 2,
      kind: "TCP",
      fields: {
        src: "203.0.113.50",
        sport: "54321",
        dst: "198.51.100.10",
        dport: "22",
      },
      raw: "TCP 203.0.113.50:54321 -> 198.51.100.10:22",
    },
  ],
  alerts: [
    {
      alert_id: "R-001:1",
      rule_id: "R-001",
      track_value: "203.0.113.50",
      level: "높음",
      category: "인증 시도",
      msg: "반복된 로그인 실패 탐지",
      evidence: [1],
      confidence: "높음",
      confidence_reason: "단시간 반복",
      why: "무차별 대입 의심",
      next_steps: "성공 여부 확인",
      wireshark_filter: "ip.src == 203.0.113.50",
      caution: "정상 오타 가능",
      suricata_example: 'alert tcp 203.0.113.50 any -> any 22 (msg:"SSH fail"; sid:1;)',
      verdict: "후속 성공 없음",
      verdict_evidence: [],
      verdict_reason: "",
    },
  ],
  conversations: [
    {
      uid: "conv-1",
      protocol: "TCP",
      service: "ssh",
      stream: 0,
      a: "203.0.113.50:54321",
      b: "198.51.100.10:22",
      start: "2026-03-10T10:00:00Z",
      duration: 1.0,
      packets: 4,
      bytes: 400,
      state: "SF",
      history: "ShADadfF",
      packet_numbers: [2],
    },
  ],
  timeline: [
    { source: "log", number: 1, when: "2026-03-10T10:00:00Z" },
    { source: "packet", number: 2, when: "2026-03-10T10:00:05Z" },
  ],
  summary: {
    log_count: 1,
    packet_count: 1,
    alert_count: 1,
    conversation_count: 1,
    unparsed_count: 0,
  },
};

const mockDissect: DissectResponse = {
  record: {
    line_number: 1,
    kind: "sshd_failed",
    fields: { srcip: "203.0.113.50", user: "root" },
    raw: "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50 TCP SF",
  },
  pieces: [
    {
      number: 1,
      label: "사용자",
      text: "root",
      explanation: "로그인을 시도한 계정 이름입니다.",
    },
    {
      number: 2,
      label: "프로토콜 코드",
      text: "TCP",
      explanation: "전송 프로토콜입니다.",
    },
  ],
};

const mockQueryResponse: QueryTranslateResponse = {
  wireshark: "ip.src == 203.0.113.50",
  tshark: 'tshark -r ssh_repeated_fail.pcap -Y "ip.src == 203.0.113.50"',
  awk: null,
  suricata: 'alert tcp 203.0.113.50 any -> any 22 (msg:"SSH fail"; sid:1;)',
  reason: null,
};

function setupMockFetch() {
  mockFetch.mockImplementation(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === "/api/glossary") return jsonResponse(mockGlossary);
    if (url === "/api/scenarios") return jsonResponse(mockScenarios);
    if (url.startsWith("/api/analyze/scenario/")) return jsonResponse(mockAnalyze);
    if (url === "/api/records/dissect") return jsonResponse(mockDissect);
    if (url.startsWith("/api/alerts/")) {
      return jsonResponse({ alert: mockAnalyze.alerts[0], steps: [] });
    }
    if (url === "/api/query/translate") return jsonResponse(mockQueryResponse);
    return jsonResponse({ detail: `Unhandled: ${url}` }, 404);
  });
}

describe("PR 3 learning interactions integration", () => {
  beforeEach(() => {
    mockFetch.mockReset();
    setupMockFetch();
  });

  it("loads /api/glossary once and toggles GlossaryDrawer via Cmd+K / TopBar", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("반복된 로그인 실패 탐지");
    const glossaryCalls = mockFetch.mock.calls.filter(
      ([url]) => url === "/api/glossary",
    );
    expect(glossaryCalls).toHaveLength(1);

    // Open with Cmd+K
    fireEvent.keyDown(document, { key: "k", metaKey: true, cancelable: true });
    expect(await screen.findByRole("dialog", { name: "용어 사전" })).toBeInTheDocument();

    // Close with Cmd+K (must not double-toggle)
    fireEvent.keyDown(document, { key: "k", metaKey: true, cancelable: true });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "용어 사전" })).not.toBeInTheDocument();
    });

    // Open with TopBar button
    await user.click(screen.getByRole("button", { name: "용어 검색 (Cmd+K)" }));
    expect(await screen.findByRole("dialog", { name: "용어 사전" })).toBeInTheDocument();
  });

  it("applies GlossaryTooltip only to structured headers/values, never raw free text", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("반복된 로그인 실패 탐지");
    const table = screen.getByRole("table");

    // Structured header + kind value get tooltip triggers
    expect(
      within(table).getByRole("button", { name: "종류 용어 설명" }),
    ).toBeInTheDocument();
    expect(
      within(table).getByRole("button", { name: "sshd 용어 설명" }),
    ).toBeInTheDocument();

    // Raw cell containing "TCP SF" must NOT have tooltip triggers inside it
    const rawCell = within(table)
      .getByText(/Failed password for root from 203\.0\.113\.50 TCP SF/)
      .closest("td");
    expect(rawCell).not.toBeNull();
    expect(within(rawCell!).queryAllByRole("button")).toHaveLength(0);

    // Conversation view structured state SF gets tooltip
    const segmentGroup = screen.getByRole("group", { name: "이벤트 구분" });
    await user.click(within(segmentGroup).getByRole("button", { name: "대화" }));
    expect(
      within(screen.getByRole("table")).getByRole("button", { name: "SF 용어 설명" }),
    ).toBeInTheDocument();
  });

  it("renders QueryCopyPanel in Inspector, translates with filters on pivot, and shows copied feedback", async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
    render(<App />);

    const inspector = screen.getByLabelText("선택한 기록 해부");
    expect(
      await within(inspector).findByText("ip.src == 203.0.113.50"),
    ).toBeInTheDocument();
    expect(
      within(inspector).getByText(
        'tshark -r ssh_repeated_fail.pcap -Y "ip.src == 203.0.113.50"',
      ),
    ).toBeInTheDocument();
    expect(
      within(inspector).getByText(
        'alert tcp 203.0.113.50 any -> any 22 (msg:"SSH fail"; sid:1;)',
      ),
    ).toBeInTheDocument();

    // Exact-token tooltip on Inspector dissector label/value
    expect(
      within(inspector).getAllByRole("button", { name: "사용자 용어 설명" }).length,
    ).toBeGreaterThan(0);
    expect(
      within(inspector).getAllByRole("button", { name: "TCP 용어 설명" }).length,
    ).toBeGreaterThan(0);

    // 1-click copy -> "복사됨" feedback
    await user.click(
      within(inspector).getByRole("button", { name: "Wireshark 쿼리 복사" }),
    );
    expect(writeText).toHaveBeenCalledWith("ip.src == 203.0.113.50");
    expect(await within(inspector).findByText("복사됨")).toBeInTheDocument();

    // 1-click IP pivot sends QueryFilterCond[] to /api/query/translate
    await user.click(within(inspector).getByRole("button", { name: "이 IP만 보기" }));
    await waitFor(() => {
      const translateCalls = mockFetch.mock.calls.filter(
        ([url]) => url === "/api/query/translate",
      );
      const lastBody = JSON.parse(
        String(translateCalls[translateCalls.length - 1]?.[1]?.body ?? "{}"),
      ) as { filters?: Array<{ field: string; op?: string; value: string }>; filename?: string };
      expect(lastBody.filters).toEqual([
        { field: "srcip", op: "==", value: "203.0.113.50" },
      ]);
      expect(lastBody.filename).toBe("ssh_repeated_fail.pcap");
    });
  });
});
