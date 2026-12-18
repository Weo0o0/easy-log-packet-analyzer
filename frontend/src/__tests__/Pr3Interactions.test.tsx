import { vi, describe, it, expect, beforeEach, afterEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../App";
import { GlossaryTooltip } from "../components/GlossaryTooltip";
import { lookupGlossaryTerm } from "../utils/glossary";
import type {
  AnalyzeResponse,
  DissectResponse,
  EvidenceResponse,
  GlossaryMap,
  QueryTranslateResponse,
  ScenarioItem,
} from "../types/api";

const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

const scrollIntoViewMock = vi.fn();
const originalScrollIntoView = HTMLElement.prototype.scrollIntoView;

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
  번호: { 뜻: "항목의 순번입니다.", 분류: "열", 비유: "" },
  SF: {
    뜻: "연결이 정상적으로 끝난 상태입니다.",
    분류: "연결 상태",
    비유: "자연스럽게 통화를 끊은 상황",
  },
  S0: {
    뜻: "연결 요청만 보내고 응답이 없는 상태입니다.",
    분류: "연결 상태",
    비유: "전화를 걸었는데 상대가 받지 않은 상황",
  },
  TCP: {
    뜻: "순서를 확인하며 보내는 프로토콜입니다.",
    분류: "프로토콜",
    비유: "등기 우편",
  },
  sshd: {
    뜻: "원격 로그인 서버 프로그램입니다.",
    분류: "보안/로그",
    비유: "출입문 경비원",
  },
  사용자: { 뜻: "로그에 기록된 계정 이름입니다.", 분류: "열", 비유: "" },
};

const mockScenarios: ScenarioItem[] = [
  {
    id: "ssh_repeated_fail",
    title: "SSH 로그인 실패",
    stages: ["log", "packet"],
    log_file: "auth.log",
    packet_file: "ssh_repeated_fail.pcap",
    line_count: 4,
    packet_count: 1,
    alert_count: 1,
    ips: ["203.0.113.50", "198.51.100.99"],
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
      record_id: "packet:5",
      source: "packet",
      line_number: 5,
      kind: "TCP",
      fields: {
        src: "203.0.113.50",
        sport: "54321",
        dst: "198.51.100.10",
        dport: "22",
      },
      raw: "TCP 203.0.113.50:54321 -> 198.51.100.10:22",
    },
    {
      record_id: "log:2",
      source: "log",
      line_number: 2,
      kind: "sshd_failed",
      fields: { srcip: "203.0.113.50", user: "admin" },
      raw: "Mar 10 10:00:03 host sshd[2]: Failed password for admin from 203.0.113.50",
    },
    {
      record_id: "log:3",
      source: "log",
      line_number: 3,
      kind: "sshd_accepted",
      fields: { srcip: "203.0.113.50", user: "root" },
      raw: "Mar 10 10:00:08 host sshd[3]: Accepted password for root from 203.0.113.50",
    },
    {
      record_id: "log:4",
      source: "log",
      line_number: 4,
      kind: "sshd_failed",
      fields: { srcip: "198.51.100.99", user: "guest" },
      raw: "Mar 10 10:00:30 host sshd[4]: Failed password for guest from 198.51.100.99",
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
      evidence: [1, 2],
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
      state: "S0",
      history: "S",
      packet_numbers: [5],
    },
  ],
  timeline: [
    { source: "log", number: 1, when: "2026-03-10T10:00:00Z" },
    { source: "packet", number: 5, when: "2026-03-10T10:00:02Z" },
    { source: "log", number: 2, when: "2026-03-10T10:00:03Z" },
    { source: "log", number: 3, when: "2026-03-10T10:00:08Z" },
    { source: "log", number: 4, when: "2026-03-10T10:00:30Z" },
  ],
  summary: {
    log_count: 4,
    packet_count: 1,
    alert_count: 1,
    conversation_count: 1,
    unparsed_count: 0,
  },
};

const mockEvidenceResponse: EvidenceResponse = {
  alert: mockAnalyze.alerts[0],
  steps: [
    {
      index: 1,
      total: 2,
      when: "2026-03-10T10:00:00Z",
      when_text: "10:00:00",
      number: 1,
      summary: "#1 Failed password for root",
      explanation: "첫 번째 로그인 실패",
      related_packets: [5],
      chain: [],
    },
    {
      index: 2,
      total: 2,
      when: "2026-03-10T10:00:03Z",
      when_text: "10:00:03",
      number: 2,
      summary: "#2 Failed password for admin",
      explanation: "두 번째 로그인 실패",
      related_packets: [],
      chain: [],
    },
  ],
};

const mockDissectByRecordId: Record<string, DissectResponse> = {
  "log:1": {
    record: {
      line_number: 1,
      kind: "sshd_failed",
      fields: { srcip: "203.0.113.50", user: "root" },
      raw: mockAnalyze.records[0].raw,
    },
    pieces: [
      {
        number: 1,
        label: "사용자",
        text: "root",
        explanation: "첫 번째 로그인 시도 계정입니다.",
      },
      {
        number: 2,
        label: "프로토콜 코드",
        text: "TCP",
        explanation: "전송 프로토콜입니다.",
      },
    ],
  },
  "log:2": {
    record: {
      line_number: 2,
      kind: "sshd_failed",
      fields: { srcip: "203.0.113.50", user: "admin" },
      raw: mockAnalyze.records[2].raw,
    },
    pieces: [
      {
        number: 1,
        label: "사용자",
        text: "admin",
        explanation: "두 번째 로그인 시도 계정입니다.",
      },
    ],
  },
  "log:3": {
    record: {
      line_number: 3,
      kind: "sshd_accepted",
      fields: { srcip: "203.0.113.50", user: "root" },
      raw: mockAnalyze.records[3].raw,
    },
    pieces: [
      {
        number: 1,
        label: "사용자",
        text: "root",
        explanation: "후속 로그인 성공 계정입니다.",
      },
    ],
  },
};

const mockQueryResponse: QueryTranslateResponse = {
  wireshark: "ip.src == 203.0.113.50",
  tshark: 'tshark -r ssh_repeated_fail.pcap -Y "ip.src == 203.0.113.50"',
  awk: null,
  suricata: 'alert tcp 203.0.113.50 any -> any 22 (msg:"SSH fail"; sid:1;)',
  reason: null,
};

function setupMockFetch(overrides?: {
  analyze?: AnalyzeResponse;
  query?: QueryTranslateResponse;
}) {
  const analyzePayload = overrides?.analyze ?? mockAnalyze;
  const queryPayload = overrides?.query ?? mockQueryResponse;

  mockFetch.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === "/api/glossary") return jsonResponse(mockGlossary);
    if (url === "/api/scenarios") return jsonResponse(mockScenarios);
    if (url.startsWith("/api/analyze/scenario/")) return jsonResponse(analyzePayload);
    if (url.startsWith("/api/alerts/")) return jsonResponse(mockEvidenceResponse);
    if (url === "/api/query/translate") return jsonResponse(queryPayload);
    if (url === "/api/records/dissect") {
      const body = init?.body
        ? (JSON.parse(String(init.body)) as { record_id?: string })
        : {};
      const dissect =
        (body.record_id && mockDissectByRecordId[body.record_id]) ||
        mockDissectByRecordId["log:1"];
      return jsonResponse(dissect);
    }
    return jsonResponse({ detail: `Unhandled: ${url}` }, 404);
  });
}

describe("PR 3 interactions", () => {
  beforeEach(() => {
    mockFetch.mockReset();
    scrollIntoViewMock.mockReset();
    HTMLElement.prototype.scrollIntoView = scrollIntoViewMock;
    setupMockFetch();
  });

  afterEach(() => {
    HTMLElement.prototype.scrollIntoView = originalScrollIntoView;
  });

  it("navigates evidence 1/N, highlights & scrolls table row, and syncs inspector", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("근거 1/2");
    const inspector = screen.getByLabelText("선택한 기록 해부");
    expect(await within(inspector).findByText("첫 번째 로그인 시도 계정입니다.")).toBeInTheDocument();

    const prevBtn = screen.getByRole("button", { name: "이전 근거" });
    const nextBtn = screen.getByRole("button", { name: "다음 근거" });
    expect(prevBtn).toBeDisabled();
    expect(nextBtn).toBeEnabled();

    await user.click(nextBtn);

    await waitFor(() => {
      expect(screen.getByText("근거 2/2")).toBeInTheDocument();
    });
    expect(prevBtn).toBeEnabled();
    expect(nextBtn).toBeDisabled();

    const table = screen.getByRole("table");
    const secondRow = within(table)
      .getByText(/Failed password for admin from 203\.0\.113\.50/)
      .closest("tr");
    expect(secondRow).not.toBeNull();
    expect(secondRow).toHaveClass("is-selected", "is-evidence-active");
    expect(secondRow).toHaveAttribute("data-highlighted", "true");
    expect(scrollIntoViewMock).toHaveBeenCalledWith({
      block: "nearest",
      behavior: "smooth",
    });

    expect(await within(inspector).findByText("#2")).toBeInTheDocument();
    expect(
      await within(inspector).findByText("두 번째 로그인 시도 계정입니다."),
    ).toBeInTheDocument();

    scrollIntoViewMock.mockClear();
    await user.click(prevBtn);

    await waitFor(() => {
      expect(screen.getByText("근거 1/2")).toBeInTheDocument();
    });
    const firstRow = within(table)
      .getByText(/Failed password for root from 203\.0\.113\.50/)
      .closest("tr");
    expect(firstRow).not.toBeNull();
    expect(firstRow).toHaveClass("is-selected", "is-evidence-active");
    expect(firstRow).toHaveAttribute("data-highlighted", "true");
    expect(scrollIntoViewMock).toHaveBeenCalledWith({
      block: "nearest",
      behavior: "smooth",
    });
    expect(await within(inspector).findByText("#1")).toBeInTheDocument();
    expect(
      await within(inspector).findByText("첫 번째 로그인 시도 계정입니다."),
    ).toBeInTheDocument();
  });

  it("renders 3 inspector pivots in order, executes each pivot, and applies time settings popover", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("반복된 로그인 실패 탐지");
    const inspector = screen.getByLabelText("선택한 기록 해부");
    const pivotSection = within(inspector).getByRole("region", { name: "1클릭 피벗" });
    const pivotButtons = within(pivotSection).getAllByRole("button");

    expect(pivotButtons.map((btn) => btn.textContent?.trim())).toEqual([
      "이 IP만 보기",
      "±5초 주변 보기",
      "후속 성공 확인",
    ]);

    // 1) 이 IP만 보기
    await user.click(pivotButtons[0]);
    expect(await screen.findByText("srcip:203.0.113.50")).toBeInTheDocument();
    expect(
      within(screen.getByRole("table")).queryByText(/198\.51\.100\.99/),
    ).not.toBeInTheDocument();

    // 2) ±5초 주변 보기
    await user.click(pivotButtons[1]);
    expect(await screen.findByText("±5초 @ 10:00:00")).toBeInTheDocument();
    expect(
      within(screen.getByRole("table")).queryByText(/Accepted password for root/),
    ).not.toBeInTheDocument();

    // 3) 후속 성공 확인
    await user.click(pivotButtons[2]);
    expect(
      await within(pivotSection).findByText(/후속 성공·응답 행\(#3\)으로 이동했습니다 \(총 \d+건\)\./),
    ).toBeInTheDocument();
    expect(await within(inspector).findByText("#3")).toBeInTheDocument();

    // 4) 시간 설정 팝오버 변경 반영
    await user.click(screen.getByRole("button", { name: /시간 설정/ }));
    const timeDialog = screen.getByRole("dialog", { name: "시간 설정" });
    await user.selectOptions(
      within(timeDialog).getByLabelText(/로그 시간대/),
      "UTC",
    );
    const yearInput = within(timeDialog).getByLabelText(/sshd 연도/);
    await user.clear(yearInput);
    await user.type(yearInput, "2025");
    const windowInput = within(timeDialog).getByLabelText(/앞뒤 초/);
    await user.clear(windowInput);
    await user.type(windowInput, "10");
    await user.click(within(timeDialog).getByRole("button", { name: "적용" }));

    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "시간 설정" })).not.toBeInTheDocument();
    });

    await waitFor(() => {
      const analyzeUrls = mockFetch.mock.calls
        .map(([url]) => String(url))
        .filter((url) => url.startsWith("/api/analyze/scenario/"));
      const lastAnalyzeUrl = analyzeUrls[analyzeUrls.length - 1];
      expect(lastAnalyzeUrl).toContain("log_tz=UTC");
      expect(lastAnalyzeUrl).toContain("sshd_year=2025");
      expect(lastAnalyzeUrl).toContain("window_seconds=10");
    });

    expect(screen.getByRole("button", { name: /시간 설정/ })).toHaveTextContent("±10s");
    const updatedWindowBtn = await within(inspector).findByRole("button", {
      name: "±10초 주변 보기",
    });
    await user.click(updatedWindowBtn);
    expect(await screen.findByText("±10초 @ 10:00:00")).toBeInTheDocument();
  });

  it("toggles tutor explanation ON by default (<=3 items + disclaimer) and hides when OFF", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("반복된 로그인 실패 탐지");
    const inspector = screen.getByLabelText("선택한 기록 해부");
    const tutorToggle = screen.getByRole("button", { name: /튜터 해설/ });

    expect(tutorToggle).toHaveAttribute("aria-pressed", "true");
    expect(tutorToggle).toHaveTextContent("ON");

    const tutorSection = within(inspector).getByRole("region", { name: "튜터 해설" });
    const terms = within(tutorSection).getAllByRole("term");
    expect(terms).toHaveLength(3);
    expect(terms.map((el) => el.textContent?.trim())).toEqual([
      "왜 봐야 하나요",
      "다음 확인 단계",
      "오해 주의",
    ]);
    expect(
      within(tutorSection).getByText("자동 참고용이며 최종 판단은 사람이 합니다."),
    ).toBeInTheDocument();

    await user.click(tutorToggle);
    expect(tutorToggle).toHaveAttribute("aria-pressed", "false");
    expect(tutorToggle).toHaveTextContent("OFF");
    expect(
      within(inspector).queryByRole("region", { name: "튜터 해설" }),
    ).not.toBeInTheDocument();
  });

  it("matches glossary tooltips strictly on token boundaries and closes popover on Escape", async () => {
    const user = userEvent.setup();

    // Boundary check: '번호' matches itself, '비밀번호' must NOT match '번호'
    expect(lookupGlossaryTerm("번호", mockGlossary)?.term).toBe("번호");
    expect(lookupGlossaryTerm("비밀번호", mockGlossary)).toBeNull();
    expect(lookupGlossaryTerm("S0", mockGlossary)?.term).toBe("S0");
    expect(lookupGlossaryTerm("sshd", mockGlossary)?.term).toBe("sshd");

    // Isolated component check for '비밀번호' (no '?' trigger)
    const { unmount } = render(
      <GlossaryTooltip text="비밀번호" glossary={mockGlossary} />,
    );
    expect(screen.getByText("비밀번호")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    unmount();

    // Integrated table headers, sshd, S0, and raw cell exclusion
    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");

    const table = screen.getByRole("table");
    const kindHeaderTrigger = within(table).getByRole("button", { name: "종류 용어 설명" });
    expect(kindHeaderTrigger).toBeInTheDocument();
    expect(
      within(table).getByRole("button", { name: "시간 용어 설명" }),
    ).toBeInTheDocument();
    expect(
      within(table).getAllByRole("button", { name: "sshd 용어 설명" }).length,
    ).toBeGreaterThan(0);

    // Raw text cell must never have tooltip triggers
    const rawCell = within(table)
      .getByText(/Failed password for root from 203\.0\.113\.50 TCP SF/)
      .closest("td");
    expect(rawCell).not.toBeNull();
    expect(within(rawCell!).queryAllByRole("button")).toHaveLength(0);

    // Open column header popover and close via Escape
    await user.click(kindHeaderTrigger);
    const headerTooltip = screen.getByRole("tooltip");
    expect(headerTooltip).toHaveTextContent("로그 이벤트 또는 네트워크 프로토콜입니다.");
    fireEvent.keyDown(document, { key: "Escape", cancelable: true });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    // Conversation view: structured state 'S0' opens popover and closes via Escape
    const segmentGroup = screen.getByRole("group", { name: "이벤트 구분" });
    await user.click(within(segmentGroup).getByRole("button", { name: "대화" }));

    const convTable = screen.getByRole("table");
    const s0Trigger = within(convTable).getByRole("button", { name: "S0 용어 설명" });
    await user.click(s0Trigger);
    expect(screen.getByRole("tooltip")).toHaveTextContent(
      "연결 요청만 보내고 응답이 없는 상태입니다.",
    );
    fireEvent.keyDown(document, { key: "Escape", cancelable: true });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });

  it("opens glossary drawer via Cmd+K, Ctrl+K, and top button, searches terms, and closes with Escape", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");

    // Open with Cmd+K -> close with Escape
    fireEvent.keyDown(document, { key: "k", metaKey: true, cancelable: true });
    expect(await screen.findByRole("dialog", { name: "용어 사전" })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape", cancelable: true });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "용어 사전" })).not.toBeInTheDocument();
    });

    // Open with Ctrl+K -> search -> close with Escape
    fireEvent.keyDown(document, { key: "k", ctrlKey: true, cancelable: true });
    const dialog = await screen.findByRole("dialog", { name: "용어 사전" });
    const searchInput = within(dialog).getByRole("searchbox", { name: "용어 검색" });
    await user.type(searchInput, "sshd");
    expect(
      within(dialog).getByText("원격 로그인 서버 프로그램입니다."),
    ).toBeInTheDocument();
    expect(
      within(dialog).queryByText("연결이 정상적으로 끝난 상태입니다."),
    ).not.toBeInTheDocument();

    fireEvent.keyDown(document, { key: "Escape", cancelable: true });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "용어 사전" })).not.toBeInTheDocument();
    });

    // Open with top button -> close with Escape
    await user.click(screen.getByRole("button", { name: "용어 검색 (Cmd+K)" }));
    expect(await screen.findByRole("dialog", { name: "용어 사전" })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape", cancelable: true });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "용어 사전" })).not.toBeInTheDocument();
    });
  });

  it("copies Wireshark/tshark/Suricata queries with feedback and renders XSS payload as plain text", async () => {
    const xssPayload = "<img src=x onerror=alert(1)>";
    setupMockFetch({
      analyze: {
        ...mockAnalyze,
        records: [
          {
            ...mockAnalyze.records[0],
            raw: `Mar 10 10:00:00 host sshd[1]: Failed user ${xssPayload}`,
          },
          ...mockAnalyze.records.slice(1),
        ],
      },
      query: {
        ...mockQueryResponse,
        awk: `awk '/${xssPayload}/' auth.log`,
      },
    });

    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
    render(<App />);

    const inspector = screen.getByLabelText("선택한 기록 해부");
    const queryPanel = await within(inspector).findByRole("region", {
      name: "번역 쿼리 복사",
    });

    expect(
      await within(queryPanel).findByText("ip.src == 203.0.113.50"),
    ).toBeInTheDocument();

    // Copy Wireshark
    const wiresharkBtn = within(queryPanel).getByRole("button", {
      name: "Wireshark 쿼리 복사",
    });
    await user.click(wiresharkBtn);
    expect(writeText).toHaveBeenCalledWith("ip.src == 203.0.113.50");
    expect(wiresharkBtn).toHaveTextContent("복사됨");
    expect(
      within(queryPanel).getByText("Wireshark 쿼리가 복사되었습니다."),
    ).toBeInTheDocument();

    // Copy tshark
    const tsharkBtn = within(queryPanel).getByRole("button", {
      name: "tshark 쿼리 복사",
    });
    await user.click(tsharkBtn);
    expect(writeText).toHaveBeenCalledWith(
      'tshark -r ssh_repeated_fail.pcap -Y "ip.src == 203.0.113.50"',
    );
    expect(tsharkBtn).toHaveTextContent("복사됨");
    expect(
      within(queryPanel).getByText("tshark 쿼리가 복사되었습니다."),
    ).toBeInTheDocument();

    // Copy Suricata
    const suricataBtn = within(queryPanel).getByRole("button", {
      name: "Suricata 쿼리 복사",
    });
    await user.click(suricataBtn);
    expect(writeText).toHaveBeenCalledWith(
      'alert tcp 203.0.113.50 any -> any 22 (msg:"SSH fail"; sid:1;)',
    );
    expect(suricataBtn).toHaveTextContent("복사됨");
    expect(
      within(queryPanel).getByText("Suricata 쿼리가 복사되었습니다."),
    ).toBeInTheDocument();

    // Verify XSS payload is rendered as plain text (never parsed as HTML <img>)
    expect(document.querySelector("img")).toBeNull();
    expect(
      within(queryPanel).getByText(`awk '/${xssPayload}/' auth.log`),
    ).toBeInTheDocument();
    expect(
      within(inspector).getByText(`Mar 10 10:00:00 host sshd[1]: Failed user ${xssPayload}`),
    ).toBeInTheDocument();
  });
});
