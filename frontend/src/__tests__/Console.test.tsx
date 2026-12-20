import { vi, describe, it, expect, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../App";
import type {
  AnalyzeResponse,
  DissectResponse,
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

const mockScenarios: ScenarioItem[] = [
  {
    id: "ssh_repeated_fail",
    title: "SSH 로그인 실패",
    stages: ["log", "packet"],
    log_file: "auth.log",
    packet_file: "ssh_repeated_fail.pcap",
    line_count: 50,
    packet_count: 30,
    alert_count: 1,
    ips: ["203.0.113.50", "198.51.100.10"],
  },
  {
    id: "dns_query_answer",
    title: "DNS 질문과 대답",
    stages: ["packet"],
    log_file: null,
    packet_file: "dns_query_answer.pcap",
    line_count: 0,
    packet_count: 15,
    alert_count: 1,
    ips: ["192.0.2.22", "198.51.100.53"],
  },
];

const sshAnalyzeResponse: AnalyzeResponse = {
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
      raw: "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50",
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
        flags: "S",
      },
      raw: "TCP 203.0.113.50:54321 -> 198.51.100.10:22 [SYN]",
    },
  ],
  alerts: [
    {
      alert_id: "ssh_brute_force:1",
      rule_id: "ssh_brute_force",
      track_value: "203.0.113.50",
      level: "높음",
      category: "인증 시도",
      msg: "반복된 로그인 실패 탐지",
      evidence: [1],
      confidence: "높음",
      confidence_reason: "1분 이내 8회 실패",
      why: "무차별 대입 공격 의심",
      next_steps: "Accepted 로그인 확인",
      wireshark_filter: "ip.src == 203.0.113.50",
      caution: "",
      suricata_example: "",
      verdict: "후속 성공 없음",
      verdict_evidence: [],
      verdict_reason: "",
    },
  ],
  conversations: [
    {
      uid: "conv-ssh-1",
      protocol: "TCP",
      service: "ssh",
      stream: 0,
      a: "203.0.113.50:54321",
      b: "198.51.100.10:22",
      start: "2026-03-10T10:00:00Z",
      duration: 1.2,
      packets: 6,
      bytes: 720,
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

const dnsAnalyzeResponse: AnalyzeResponse = {
  scenario_id: "dns_query_answer",
  log_name: null,
  packet_name: "dns_query_answer.pcap",
  records: [
    {
      record_id: "packet:10",
      source: "packet",
      line_number: 10,
      kind: "DNS",
      fields: {
        src: "192.0.2.22",
        sport: "53000",
        dst: "198.51.100.53",
        dport: "53",
      },
      raw: "DNS Standard query A example.test from 192.0.2.22 to 198.51.100.53",
    },
  ],
  alerts: [
    {
      alert_id: "dns_burst:1",
      rule_id: "dns_burst",
      track_value: "192.0.2.22",
      level: "중간",
      category: "DNS",
      msg: "비정상 DNS 질의 반복",
      evidence: [10],
      confidence: "중간",
      confidence_reason: "짧은 시간 다수 질의",
      why: "외부 도메인 조회 확인 필요",
      next_steps: "질의 도메인 확인",
      wireshark_filter: "ip.src == 192.0.2.22 && udp.port == 53",
      caution: "",
      suricata_example: "",
      verdict: "추가 확인 필요",
      verdict_evidence: [10],
      verdict_reason: "후속 응답 검증 필요",
    },
  ],
  conversations: [],
  timeline: [{ source: "packet", number: 10, when: "2026-03-10T10:05:00Z" }],
  summary: {
    log_count: 0,
    packet_count: 1,
    alert_count: 1,
    conversation_count: 0,
    unparsed_count: 0,
  },
};

const dissectByRecordId: Record<string, DissectResponse> = {
  "log:1": {
    record: {
      line_number: 1,
      kind: "sshd_failed",
      fields: { srcip: "203.0.113.50", user: "root" },
      raw: "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50",
    },
    pieces: [
      {
        number: 1,
        label: "인증 시도",
        text: "Failed password for root from 203.0.113.50",
        explanation: "SSH 로그인 실패 감지",
      },
    ],
  },
  "packet:1": {
    record: {
      line_number: 2,
      kind: "TCP",
      fields: {
        src: "203.0.113.50",
        sport: "54321",
        dst: "198.51.100.10",
        dport: "22",
        flags: "S",
      },
      raw: "TCP 203.0.113.50:54321 -> 198.51.100.10:22 [SYN]",
    },
    pieces: [
      {
        number: 1,
        label: "TCP 연결 시작",
        text: "203.0.113.50:54321 -> 198.51.100.10:22 [SYN]",
        explanation: "SSH 포트 22번으로 연결 요청을 보냈습니다.",
      },
    ],
  },
  "packet:10": {
    record: {
      line_number: 10,
      kind: "DNS",
      fields: {
        src: "192.0.2.22",
        sport: "53000",
        dst: "198.51.100.53",
        dport: "53",
      },
      raw: "DNS Standard query A example.test from 192.0.2.22 to 198.51.100.53",
    },
    pieces: [
      {
        number: 1,
        label: "DNS 질의",
        text: "example.test -> 198.51.100.53:53",
        explanation: "도메인 주소 조회 요청입니다.",
      },
    ],
  },
};

function setupFetchMock(options?: {
  scenarios?: ScenarioItem[];
  analyzeById?: Record<string, AnalyzeResponse>;
  dissectMap?: Record<string, DissectResponse>;
}) {
  const scenarios = options?.scenarios ?? mockScenarios;
  const analyzeById = options?.analyzeById ?? {
    ssh_repeated_fail: sshAnalyzeResponse,
    dns_query_answer: dnsAnalyzeResponse,
  };
  const dissectMap = options?.dissectMap ?? dissectByRecordId;

  mockFetch.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();

    if (url === "/api/scenarios") {
      return jsonResponse(scenarios);
    }

    const scenarioMatch = /^\/api\/analyze\/scenario\/([^/?]+)$/.exec(url);
    if (scenarioMatch) {
      const id = decodeURIComponent(scenarioMatch[1]);
      const payload = analyzeById[id];
      return payload
        ? jsonResponse(payload)
        : jsonResponse({ detail: "시나리오를 찾을 수 없습니다." }, 404);
    }

    if (url === "/api/records/dissect") {
      const body = init?.body ? (JSON.parse(String(init.body)) as { record_id?: string }) : {};
      const payload = body.record_id ? dissectMap[body.record_id] : undefined;
      return payload
        ? jsonResponse(payload)
        : jsonResponse({ detail: "해부 대상 기록이 없습니다." }, 404);
    }

    return jsonResponse({ detail: `Unhandled request: ${url}` }, 404);
  });
}

describe("Console API integration tests", () => {
  beforeEach(() => {
    mockFetch.mockReset();
    setupFetchMock();
  });

  it("제로 온보딩·배너 닫기: 초기 API 호출 후 경고 1번·이벤트 표·해부 결과 표시 및 안내 배너 닫기", async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    expect(await screen.findByText("SSH 로그인 실패 감지")).toBeInTheDocument();

    expect(mockFetch).toHaveBeenCalledWith(
      "/api/scenarios",
      expect.objectContaining({ method: "GET" }),
    );
    expect(mockFetch).toHaveBeenCalledWith(
      "/api/analyze/scenario/ssh_repeated_fail",
      expect.objectContaining({ method: "POST" }),
    );
    expect(mockFetch).toHaveBeenCalledWith(
      "/api/records/dissect",
      expect.objectContaining({ method: "POST" }),
    );

    const alertButton = screen.getByRole("button", { name: /반복된 로그인 실패 탐지/ });
    expect(alertButton).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("table")).toBeInTheDocument();

    const inspector = screen.getByLabelText("선택한 기록 해부");
    expect(within(inspector).getByText("한 줄 해부실")).toBeInTheDocument();
    expect(within(inspector).getByText("인증 시도")).toBeInTheDocument();
    expect(container.querySelectorAll("aside")).toHaveLength(2);

    const closeBanner = screen.getByRole("button", { name: "안내 배너 닫기" });
    await user.click(closeBanner);
    expect(screen.queryByRole("button", { name: "안내 배너 닫기" })).not.toBeInTheDocument();
  });

  it("시나리오 전환: dns_query_answer 선택 시 분석 API 호출 및 화면·인스펙터 갱신", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("SSH 로그인 실패 감지");

    const scenarioSelect = screen.getByLabelText("시나리오");
    await user.selectOptions(scenarioSelect, "dns_query_answer");

    expect(await screen.findByText("비정상 DNS 질의 반복")).toBeInTheDocument();
    expect(await screen.findByText("도메인 주소 조회 요청입니다.")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.22:53000 -> 198.51.100.53:53")).toBeInTheDocument();

    expect(mockFetch).toHaveBeenCalledWith(
      "/api/analyze/scenario/dns_query_answer",
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("행 클릭 -> 우측 인스펙터 즉시 갱신: 패킷 행 클릭 시 /api/records/dissect 호출 및 원본·해부 갱신", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("SSH 로그인 실패 감지");

    const packetRow = screen.getByText("203.0.113.50:54321 -> 198.51.100.10:22 [S]").closest("tr");
    expect(packetRow).not.toBeNull();
    await user.click(packetRow!);

    const inspector = screen.getByLabelText("선택한 기록 해부");
    expect(await within(inspector).findByText("원본 패킷")).toBeInTheDocument();
    expect(
      await within(inspector).findByText("SSH 포트 22번으로 연결 요청을 보냈습니다."),
    ).toBeInTheDocument();
    expect(
      within(inspector).getByText("TCP 203.0.113.50:54321 -> 198.51.100.10:22 [SYN]"),
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(mockFetch).toHaveBeenCalledWith(
        "/api/records/dissect",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ scenario_id: "ssh_repeated_fail", record_id: "packet:1" }),
        }),
      );
    });
  });

  it("verdict 3단계 배지 렌더링: 상태 점과 글자를 병행해 3가지 판정을 모두 표시", async () => {
    setupFetchMock({
      analyzeById: {
        ssh_repeated_fail: {
          ...sshAnalyzeResponse,
          alerts: [
            sshAnalyzeResponse.alerts[0],
            {
              alert_id: "ssh_success:2",
              rule_id: "ssh_success",
              track_value: "192.0.2.22",
              level: "높음",
              category: "인증 성공",
              msg: "반복 실패 뒤 로그인 성공",
              evidence: [1],
              confidence: "높음",
              confidence_reason: "실패 직후 Accepted 로그 확인",
              why: "계정 탈취 의심",
              next_steps: "세션 차단 및 비밀번호 변경",
              wireshark_filter: "ip.src == 192.0.2.22",
              caution: "",
              suricata_example: "",
              verdict: "침해 의심 (성공 확인)",
              verdict_evidence: [1],
              verdict_reason: "동일 IP 성공 로그 확인",
            },
            {
              alert_id: "dns_unparsed:3",
              rule_id: "dns_unparsed",
              track_value: "198.51.100.53",
              level: "낮음",
              category: "점검",
              msg: "추가 확인이 필요한 트래픽",
              evidence: [2],
              confidence: "낮음",
              confidence_reason: "로그 부재",
              why: "원인 미확정",
              next_steps: "서버 로그 대조",
              wireshark_filter: "ip.src == 198.51.100.53",
              caution: "",
              suricata_example: "",
              verdict: "추가 확인 필요",
              verdict_evidence: [2],
              verdict_reason: "근거 부족",
            },
          ],
        },
      },
    });

    const { container } = render(<App />);

    expect((await screen.findAllByText("후속 성공 없음")).length).toBeGreaterThan(0);
    expect(screen.getByText("침해 의심 (성공 확인)")).toBeInTheDocument();
    expect(screen.getByText("추가 확인 필요")).toBeInTheDocument();

    const verdictBadges = container.querySelectorAll(".verdict-badge");
    expect(verdictBadges).toHaveLength(3);
    verdictBadges.forEach((badge) => {
      expect(badge.querySelector(".status-dot")).not.toBeNull();
    });
  });

  it("XSS 안전 렌더링: 원문과 해부 조각의 img/script 태그를 텍스트로만 출력하고 DOM 요소로 실행하지 않음", async () => {
    const xssRaw = "<img src=x onerror=alert(1)><script>alert(1)</script>";
    const xssPieceText = "<script>alert('piece')</script>";

    setupFetchMock({
      analyzeById: {
        ssh_repeated_fail: {
          ...sshAnalyzeResponse,
          records: [
            {
              record_id: "log:1",
              source: "log",
              line_number: 1,
              kind: "sshd_failed",
              fields: { srcip: "203.0.113.50" },
              raw: xssRaw,
            },
          ],
          timeline: [{ source: "log", number: 1, when: "2026-03-10T10:00:00Z" }],
        },
      },
      dissectMap: {
        "log:1": {
          record: {
            line_number: 1,
            kind: "sshd_failed",
            fields: { srcip: "203.0.113.50" },
            raw: xssRaw,
          },
          pieces: [
            {
              number: 1,
              label: "원문 문자열",
              text: xssPieceText,
              explanation: "<img src=x onerror=alert(2)>",
            },
          ],
        },
      },
    });

    const { container } = render(<App />);

    expect((await screen.findAllByText(xssRaw)).length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText(xssPieceText)).toBeInTheDocument();
    expect(screen.getByText("<img src=x onerror=alert(2)>")).toBeInTheDocument();

    expect(container.querySelectorAll("script")).toHaveLength(0);
    expect(container.querySelectorAll("img")).toHaveLength(0);
  });

  it("세그먼트 필터 및 검색 필터: 전체/로그/패킷/대화 전환과 검색어 필터링 동작 확인", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText("SSH 로그인 실패 감지");
    expect(screen.getByText("이벤트 2건")).toBeInTheDocument();

    const segmentGroup = screen.getByRole("group", { name: "이벤트 구분" });
    await user.click(within(segmentGroup).getByRole("button", { name: "로그" }));
    expect(screen.getByText("이벤트 1건")).toBeInTheDocument();
    expect(screen.getByText("root @ 203.0.113.50")).toBeInTheDocument();
    expect(
      screen.queryByText("203.0.113.50:54321 -> 198.51.100.10:22 [S]"),
    ).not.toBeInTheDocument();

    await user.click(within(segmentGroup).getByRole("button", { name: "패킷" }));
    expect(screen.getByText("이벤트 1건")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.50:54321 -> 198.51.100.10:22 [S]")).toBeInTheDocument();
    expect(screen.queryByText("root @ 203.0.113.50")).not.toBeInTheDocument();

    await user.click(within(segmentGroup).getByRole("button", { name: "대화" }));
    expect(screen.getByText("대화 1건")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.50:54321")).toBeInTheDocument();
    expect(screen.getByText("SF")).toBeInTheDocument();

    await user.click(within(segmentGroup).getByRole("button", { name: "전체" }));
    expect(screen.getByText("이벤트 2건")).toBeInTheDocument();

    const searchInput = screen.getByLabelText("이벤트 검색");
    await user.type(searchInput, "198.51.100.10");
    expect(screen.getByText("이벤트 1건")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.50:54321 -> 198.51.100.10:22 [S]")).toBeInTheDocument();
    expect(screen.queryByText("root @ 203.0.113.50")).not.toBeInTheDocument();
  });
});
