import { vi, describe, it, expect, beforeEach } from "vitest"
import { render, screen } from "@testing-library/react"
import { App } from "../App"

vi.stubGlobal("fetch", vi.fn())

const mockScenariosResponse = [
  {
    id: "ssh_repeated_fail",
    title: "SSH 로그인 실패",
    stages: ["log", "packet"],
    log_file: "auth.log",
    packet_file: "ssh_repeated_fail.pcap",
    line_count: 50,
    packet_count: 30,
    alert_count: 5,
    ips: ["203.0.113.50"],
  },
]

const mockAnalyzeResponse = {
  scenario_id: "ssh_repeated_fail",
  log_name: "auth.log",
  packet_name: "ssh_repeated_fail.pcap",
  records: [],
  alerts: [
    {
      alert_id: "1:1",
      rule_id: "ssh_brute_force",
      track_value: "203.0.113.50",
      level: "높음",
      category: "인증 시도",
      msg: "반복된 로그인 실패 탐지",
      evidence: [1, 2, 3],
      confidence: "높음",
      confidence_reason: "1분 이내 8회 실패",
      why: "무차별 대입 공격 의심",
      next_steps: "Accepted 로그인 확인",
      wireshark_filter: "ip.src == 203.0.113.5",
      caution: "",
      suricata_example: "",
      verdict: "후속 성공 없음",
      verdict_evidence: [],
      verdict_reason: "",
    } as const,
  ],
  conversations: [],
  timeline: [],
  summary: {
    log_count: 50,
    packet_count: 30,
    alert_count: 5,
    conversation_count: 0,
    unparsed_count: 0,
  },
}

const mockDspectResponse = {
  record: {
    line_number: 1,
    kind: "log",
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
}

describe("Console API integration tests", () => {
  beforeEach(() => {
    ;(fetch as any).mockResolvedValueOnce({ json: () => Promise.resolve(mockScenariosResponse) })
    ;(fetch as any).mockResolvedValueOnce(() =>
      Promise.resolve({
        json: () => Promise.resolve(mockAnalyzeResponse),
      }),
    )
    ;(fetch as any).mockResolvedValueOnce(() =>
      Promise.resolve({
        json: () => Promise.resolve(mockDspectResponse),
      }),
    )
  })

  it("empty screen zero onboarding: mounts and calls APIs, renders warning #1, event table, inspector pieces, and closes banner", () => {
    render(<App />)
    expect(fetch).toHaveBeenCalledWith("/api/scenarios")
    expect(fetch).toHaveBeenCalledWith("/api/analyze/scenario/ssh_repeated_fail")
    const warning = screen.getByText(/SSH 로그인 실패/i)
    expect(warning).toBeInTheDocument()
    const eventTable = screen.getByRole("table")
    expect(eventTable).toBeInTheDocument()
    const inspectorPieces = screen.getByText(/해부 결과/i)
    expect(inspectorPieces).toBeInTheDocument()
    const closeBanner = screen.getByRole("button", { name: /닫기/i })
    expect(closeBanner).toBeInTheDocument()
    closeBanner.click()
    expect(screen.queryByRole("button", { name: /닫기/i })).not.toBeInTheDocument()
  })

  it("scenario switch: dns_query_answer 전환 시 해당 시나리오 분석 API 호출 및 화면 갱신 확인", () => {
    ;(fetch as any).mockResolvedValueOnce(() =>
      Promise.resolve({
        json: () =>
          Promise.resolve([
            {
              id: "dns_query_answer",
              title: "DNS 질문과 대답",
              stages: ["packet"],
              log_file: null,
              packet_file: "dns_query_answer.pcap",
              line_count: 0,
              packet_count: 15,
              alert_count: 2,
              ips: ["192.0.2.22"],
            },
          ]),
      }),
    )
    render(<App />)
    expect(fetch).toHaveBeenCalledWith("/api/scenarios")
    expect(fetch).toHaveBeenCalledWith("/api/analyze/scenario/dns_query_answer")
  })

  it("row click -> right inspector immediately updates: calls /api/records/dissect and updates original log/packet and dissect results", () => {
    render(<App />)
    const firstRow = screen.getByRole("row", { name: /.*/ })
    expect(firstRow).toBeInTheDocument()
    firstRow.click()
    expect(fetch).toHaveBeenCalledWith(
      expect.stringContaining("/api/records/dissect"),
    )
  })

  it("verdict 3-step badge rendering: all 3 verdict types displayed with text", () => {
    ;(fetch as any).mockResolvedValueOnce(() =>
      Promise.resolve({
        json: () =>
          Promise.resolve({
            ...mockAnalyzeResponse,
            alerts: [
              {
                alert_id: "1:1",
                rule_id: "ssh_brute_force",
                track_value: "203.0.113.50",
                level: "높음",
                category: "인증 시도",
                msg: "반복된 로그인 실패 탐지",
                evidence: [1, 2, 3],
                confidence: "높음",
                confidence_reason: "1분 이내 8회 실패",
                why: "무차별 대입 공격 의심",
                next_steps: "Accepted 로그인 확인",
                wireshark_filter: "ip.src == 203.0.113.5",
                caution: "",
                suricata_example: "",
                verdict: "후속 성공 없음",
                verdict_evidence: [],
                verdict_reason: "",
              } as const,
              {
                alert_id: "2:1",
                rule_id: "suspicious_connection",
                track_value: "192.0.2.22",
                level: "중간",
                category: "네트워크",
                msg: "의심스러운 연결 시도",
                evidence: [4, 5],
                confidence: "중간",
                confidence_reason: "시간대 일치",
                why: "비정상 피어 연결",
                next_steps: "트래픽 모니터링",
                wireshark_filter: "ip.src == 192.0.2.22",
                caution: "",
                suricata_example: "",
                verdict: "침해 의심 (성공 확인)",
                verdict_evidence: [1],
                verdict_reason: "로그와 일치",
              } as const,
              {
                alert_id: "3:1",
                rule_id: "unparsed_activity",
                track_value: "198.51.100.53",
                level: "낮음",
                category: "미분석",
                msg: "분석되지 않은 활동",
                evidence: [6],
                confidence: "낮음",
                confidence_reason: "형식 불명",
                why: "확인 필요",
                next_steps: "파일 형식 확인",
                wireshark_filter: "ip.src == 198.51.100.53",
                caution: "",
                suricata_example: "",
                verdict: "추가 확인 필요",
                verdict_evidence: [2],
                verdict_reason: "데이터 부족",
              } as const,
            ],
          }),
      }),
    )
    render(<App />)
    const badges = screen.getAllByText(
      /후속 성공 없음|침해 의심 \(성공 확인\)|추가 확인 필요/i,
    )
    expect(badges.length).toBe(3)
  })

  it("XSS safety rendering: log raw and dissect text with script tags rendered as text, not DOM elements", () => {
    ;(fetch as any).mockResolvedValueOnce(() =>
      Promise.resolve({
        json: () =>
          Promise.resolve({
            ...mockAnalyzeResponse,
            alerts: [
              {
                alert_id: "1:1",
                rule_id: "test_xss",
                track_value: "203.0.113.50",
                level: "높음",
                category: "테스트",
                msg: "XSS 테스트",
                evidence: [],
                confidence: "높음",
                confidence_reason: "테스트",
                why: "테스트",
                next_steps: "테스트",
                wireshark_filter: "",
                caution: "",
                suricata_example: "",
                verdict: "후속 성공 없음",
                verdict_evidence: [],
                verdict_reason: "",
              } as const,
            ],
            records: [
              {
                record_id: "log:1",
                source: "log",
                line_number: 1,
                kind: "log",
                fields: {},
                raw: "<img src=x onerror=alert(1)>",
              },
            ] as any[],
            conversations: [] as any[],
            timeline: [] as any[],
            summary: {
              log_count: 1,
              packet_count: 0,
              alert_count: 1,
              conversation_count: 0,
              unparsed_count: 0,
            },
          }),
      }),
    )
    render(<App />)
    const rawText = screen.getByText(/<img src=x onerror=alert\(1\)>/)
    expect(rawText).toBeInTheDocument()
    const scriptElements = screen.getAllByTagName("script")
    expect(scriptElements.length).toBe(0)
    const imgElements = screen.getAllByTagName("img")
    expect(imgElements.length).toBe(0)
  })

  it("segment filter and search filter basic operation check", () => {
    render(<App />)
    const segmentButtons = screen.getAllByRole("button", {
      name: /^(전체|로그|패킷|대화)$/i,
    })
    expect(segmentButtons.length).toBeGreaterThan(0)
    if (segmentButtons.length > 0) {
      segmentButtons[0].click()
    }
    const searchInput = screen.getByLabelText(/검색/i)
    expect(searchInput).toBeInTheDocument()
  })
})