import { vi, describe, it, expect, beforeEach, afterEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../App";
import { buildApiUrl } from "../api/client";
import { buildApiUrl as pr3BuildApiUrl } from "../api/pr3Client";
import { MAX_UPLOAD_BYTES } from "../components/UploadModal";
import type {
  AnalyzeResponse,
  DissectResponse,
  GlossaryMap,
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

function blobResponse(text: string, type: string, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    blob: async () => new Blob([text], { type }),
    json: async () => ({ detail: text }),
  } as Response;
}

const mockGlossary: GlossaryMap = {
  sshd: { 뜻: "원격 로그인 서버 프로그램입니다.", 분류: "보안/로그", 비유: "출입문 경비원" },
  종류: { 뜻: "로그 이벤트 또는 네트워크 프로토콜입니다.", 분류: "열", 비유: "" },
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

const scenarioAnalyze: AnalyzeResponse = {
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
      record_id: "packet:2",
      source: "packet",
      line_number: 2,
      kind: "TCP",
      fields: {
        src: "198.51.100.77",
        sport: "44321",
        dst: "198.51.100.10",
        dport: "22",
      },
      raw: "TCP 198.51.100.77:44321 -> 198.51.100.10:22",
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
      caution: "",
      suricata_example: "",
      verdict: "후속 성공 없음",
      verdict_evidence: [],
      verdict_reason: "",
    },
  ],
  conversations: [],
  timeline: [
    { source: "log", number: 1, when: "2026-03-10T10:00:00Z" },
    { source: "packet", number: 2, when: "2026-03-10T10:00:05Z" },
  ],
  summary: {
    log_count: 1,
    packet_count: 1,
    alert_count: 1,
    conversation_count: 0,
    unparsed_count: 0,
  },
};

const uploadedAnalyze: AnalyzeResponse = {
  scenario_id: null,
  log_name: "nginx_access.log",
  packet_name: null,
  records: [
    {
      record_id: "log:1",
      source: "log",
      line_number: 1,
      kind: "access.log",
      fields: {
        srcip: "192.0.2.88",
        method: "GET",
        path: "/admin",
        status: "401",
      },
      raw: '192.0.2.88 - - [10/Mar/2026:11:00:00 +0900] "GET /admin HTTP/1.1" 401 128',
    },
  ],
  alerts: [
    {
      alert_id: "R-WEB:1",
      rule_id: "R-WEB",
      track_value: "192.0.2.88",
      level: "중간",
      category: "웹 접근",
      msg: "관리자 경로 반복 접근",
      evidence: [1],
      confidence: "중간",
      confidence_reason: "401 응답 반복",
      why: "관리자 페이지 스캔 의심",
      next_steps: "200 응답 여부 확인",
      wireshark_filter: "ip.src == 192.0.2.88",
      caution: "",
      suricata_example: "",
      verdict: "추가 확인 필요",
      verdict_evidence: [],
      verdict_reason: "",
    },
  ],
  conversations: [],
  timeline: [{ source: "log", number: 1, when: "2026-03-10T11:00:00+09:00" }],
  summary: {
    log_count: 1,
    packet_count: 0,
    alert_count: 1,
    conversation_count: 0,
    unparsed_count: 0,
  },
};

const mockDissect: DissectResponse = {
  record: {
    line_number: 1,
    kind: "sshd_failed",
    fields: { srcip: "203.0.113.50", user: "root" },
    raw: scenarioAnalyze.records[0].raw,
  },
  pieces: [
    {
      number: 1,
      label: "출발지",
      text: "203.0.113.50",
      explanation: "접속을 시도한 주소입니다.",
    },
  ],
};

function setupMockFetch(options?: {
  uploadResponse?: () => Response;
  csvResponse?: () => Response;
  noteResponse?: () => Response;
}) {
  mockFetch.mockImplementation(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === "/api/glossary") return jsonResponse(mockGlossary);
    if (url === "/api/scenarios") return jsonResponse(mockScenarios);
    if (url.startsWith("/api/analyze/scenario/")) return jsonResponse(scenarioAnalyze);
    if (url === "/api/records/dissect") return jsonResponse(mockDissect);
    if (url.startsWith("/api/alerts/")) {
      return jsonResponse({ alert: scenarioAnalyze.alerts[0], steps: [] });
    }
    if (url === "/api/query/translate") {
      return jsonResponse({
        wireshark: null,
        tshark: null,
        awk: null,
        suricata: null,
        reason: null,
      });
    }
    if (url === "/api/analyze/upload") {
      return options?.uploadResponse
        ? options.uploadResponse()
        : jsonResponse(uploadedAnalyze);
    }
    if (url === "/api/export/csv") {
      return options?.csvResponse
        ? options.csvResponse()
        : blobResponse("time,source,kind,src_ip,summary,raw\n", "text/csv; charset=utf-8");
    }
    if (url === "/api/export/note") {
      return options?.noteResponse
        ? options.noteResponse()
        : blobResponse("# 공부 노트\n", "text/markdown; charset=utf-8");
    }
    return jsonResponse({ detail: `Unhandled: ${url}` }, 404);
  });
}

describe("PR 4 upload, export, and quiet placeholders", () => {
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;
  const originalAnchorClick = HTMLAnchorElement.prototype.click;

  let createObjectUrlMock: ReturnType<typeof vi.fn>;
  let revokeObjectUrlMock: ReturnType<typeof vi.fn>;
  let anchorClickMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    mockFetch.mockReset();
    setupMockFetch();

    createObjectUrlMock = vi.fn(() => "blob:mock-download");
    revokeObjectUrlMock = vi.fn();
    anchorClickMock = vi.fn();

    URL.createObjectURL = createObjectUrlMock;
    URL.revokeObjectURL = revokeObjectUrlMock;
    HTMLAnchorElement.prototype.click = anchorClickMock;
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
    HTMLAnchorElement.prototype.click = originalAnchorClick;
  });

  it("buildApiUrl trims trailing slash from VITE_API_BASE_URL and is shared with pr3Client", () => {
    expect(pr3BuildApiUrl).toBe(buildApiUrl);

    vi.stubEnv("VITE_API_BASE_URL", "");
    expect(buildApiUrl("/api/scenarios")).toBe("/api/scenarios");

    vi.stubEnv("VITE_API_BASE_URL", "https://api.elpa.example///");
    expect(buildApiUrl("/api/analyze/upload")).toBe(
      "https://api.elpa.example/api/analyze/upload",
    );
    expect(buildApiUrl("api/export/csv")).toBe(
      "https://api.elpa.example/api/export/csv",
    );
  });

  it("renders quiet expansion placeholders in scenario select and export menu without popups", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");
    expect(document.querySelector('input[type="file"]')).toBeNull();

    const scenarioSelect = screen.getByLabelText("시나리오");
    const proOption = within(scenarioSelect).getByRole("option", {
      name: "실전 시나리오 팩 (준비 중)",
    });
    expect(proOption).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "내보내기" }));
    const menu = screen.getByRole("menu", { name: "내보내기 메뉴" });
    expect(
      within(menu).getByRole("menuitem", { name: "현재 필터 결과 CSV" }),
    ).toBeEnabled();
    expect(
      within(menu).getByRole("menuitem", { name: "공부 노트 (Markdown)" }),
    ).toBeEnabled();

    const reportItem = within(menu).getByRole("menuitem", {
      name: /사건 보고서 \(PDF\/MD\)/,
    });
    expect(reportItem).toBeDisabled();
    expect(reportItem).toHaveTextContent("준비 중");

    // Escape closes dropdown
    fireEvent.keyDown(document, { key: "Escape", cancelable: true });
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();

    // Outside click closes dropdown
    await user.click(screen.getByRole("button", { name: "내보내기" }));
    expect(screen.getByRole("menu")).toBeInTheDocument();
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
  });

  it("enforces client-side 10MB limit, auto-detects log type, shows privacy notice, and handles server 413", async () => {
    const user = userEvent.setup();
    setupMockFetch({
      uploadResponse: () =>
        jsonResponse({ detail: "파일 크기가 10MB 제한을 넘었습니다" }, 413),
    });

    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");

    await user.click(screen.getByRole("button", { name: "내 파일 올리기" }));
    const dialog = screen.getByRole("dialog", { name: "내 파일 올리기" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(
      within(dialog).getByText(
        "회사 실무 로그나 개인정보가 담긴 파일은 올리지 마세요. 업로드한 파일은 분석 직후 삭제됩니다.",
      ),
    ).toBeInTheDocument();

    const privacyLink = within(dialog).getByText("개인정보처리방침");
    expect(privacyLink).toHaveAttribute("aria-disabled", "true");
    await user.click(privacyLink);
    expect(
      within(dialog).getByText(/정식 배포 시 연결될 예정입니다/),
    ).toBeInTheDocument();

    const logInput = within(dialog).getByLabelText(/로그 파일/) as HTMLInputElement;
    const logTypeSelect = within(dialog).getByLabelText("로그 종류") as HTMLSelectElement;

    // Auto-select evtx for .evtx file
    const evtxFile = new File(["evtx-bytes"], "security.evtx", {
      type: "application/octet-stream",
    });
    fireEvent.change(logInput, { target: { files: [evtxFile] } });
    expect(logTypeSelect.value).toBe("evtx");

    // Auto-select access for filename containing access
    const oversizedAccess = new File(["x"], "nginx_access.log", {
      type: "text/plain",
    });
    Object.defineProperty(oversizedAccess, "size", {
      value: MAX_UPLOAD_BYTES + 1,
    });
    fireEvent.change(logInput, { target: { files: [oversizedAccess] } });
    expect(logTypeSelect.value).toBe("access");

    // Client-side 10MB check disables submit and shows error without calling fetch
    const submitBtn = within(dialog).getByRole("button", { name: "업로드 후 분석" });
    expect(submitBtn).toBeDisabled();
    expect(
      within(dialog).getByText(/10MB 제한을 초과했습니다/),
    ).toBeInTheDocument();
    expect(
      mockFetch.mock.calls.filter(([url]) => url === "/api/analyze/upload"),
    ).toHaveLength(0);

    // Valid-sized file triggers POST /api/analyze/upload (without manual Content-Type) and renders 413 error
    const smallFile = new File(["GET / HTTP/1.1 200"], "nginx_access.log", {
      type: "text/plain",
    });
    fireEvent.change(logInput, { target: { files: [smallFile] } });
    expect(submitBtn).toBeEnabled();
    await user.click(submitBtn);

    expect(
      await within(dialog).findByText(/10MB 제한을 넘었습니다/),
    ).toBeInTheDocument();

    const uploadCall = mockFetch.mock.calls.find(
      ([url]) => url === "/api/analyze/upload",
    );
    expect(uploadCall).toBeDefined();
    const headers = (uploadCall?.[1]?.headers ?? {}) as Record<string, string>;
    expect(headers["Content-Type"]).toBeUndefined();

    // Backdrop click closes modal
    await user.click(screen.getByTestId("upload-modal-backdrop"));
    expect(screen.queryByRole("dialog", { name: "내 파일 올리기" })).not.toBeInTheDocument();
  });

  it("uploads file successfully, switches source, clears stale filters, and exports uploaded note", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");

    // Apply a filter chip first so we can verify upload clears stale filters
    const inspector = screen.getByLabelText("선택한 기록 해부");
    await user.click(within(inspector).getByRole("button", { name: "이 IP만 보기" }));
    expect(await screen.findByText("srcip:203.0.113.50")).toBeInTheDocument();

    // Open modal and upload
    await user.click(screen.getByRole("button", { name: "내 파일 올리기" }));
    const dialog = screen.getByRole("dialog", { name: "내 파일 올리기" });
    const logInput = within(dialog).getByLabelText(/로그 파일/) as HTMLInputElement;
    const accessFile = new File(
      ['192.0.2.88 - - [10/Mar/2026:11:00:00 +0900] "GET /admin HTTP/1.1" 401 128'],
      "nginx_access.log",
      { type: "text/plain" },
    );
    fireEvent.change(logInput, { target: { files: [accessFile] } });
    await user.click(within(dialog).getByRole("button", { name: "업로드 후 분석" }));

    // Modal closes and uploaded data renders
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "내 파일 올리기" })).not.toBeInTheDocument();
    });
    expect(await screen.findByText("관리자 경로 반복 접근")).toBeInTheDocument();
    expect(screen.queryByText("srcip:203.0.113.50")).not.toBeInTheDocument();

    const scenarioSelect = screen.getByLabelText("시나리오") as HTMLSelectElement;
    expect(scenarioSelect.value).toBe("__uploaded__");
    expect(
      within(scenarioSelect).getByRole("option", { name: "업로드: nginx_access.log" }),
    ).toBeInTheDocument();

    // Dissect call for uploaded record sends raw record payload (not scenario_id)
    await waitFor(() => {
      const dissectCalls = mockFetch.mock.calls.filter(
        ([url]) => url === "/api/records/dissect",
      );
      const lastBody = JSON.parse(
        String(dissectCalls[dissectCalls.length - 1]?.[1]?.body ?? "{}"),
      ) as { scenario_id?: string; record?: { kind: string }; source?: string };
      expect(lastBody.scenario_id).toBeUndefined();
      expect(lastBody.record?.kind).toBe("access.log");
      expect(lastBody.source).toBe("log");
    });

    // Export Markdown note for uploaded source sends file_names + alerts
    await user.click(screen.getByRole("button", { name: "내보내기" }));
    await user.click(screen.getByRole("menuitem", { name: "공부 노트 (Markdown)" }));

    await waitFor(() => {
      expect(createObjectUrlMock).toHaveBeenCalledTimes(1);
      expect(anchorClickMock).toHaveBeenCalledTimes(1);
      expect(revokeObjectUrlMock).toHaveBeenCalledWith("blob:mock-download");
    });

    const noteCall = mockFetch.mock.calls.find(([url]) => url === "/api/export/note");
    expect(noteCall).toBeDefined();
    const noteBody = JSON.parse(String(noteCall?.[1]?.body ?? "{}")) as {
      scenario_id: string | null;
      file_names?: string[];
      alerts?: Array<{
        rule_id?: string;
        track_value?: string;
        level?: string;
        category?: string;
        msg: string;
        evidence?: number[];
        confidence?: string;
        confidence_reason?: string;
      }>;
    };
    expect(noteBody.scenario_id).toBeNull();
    expect(noteBody.file_names).toEqual(["nginx_access.log"]);
    expect(noteBody.alerts?.[0]).toEqual({
      rule_id: "R-WEB",
      track_value: "192.0.2.88",
      level: "중간",
      category: "웹 접근",
      msg: "관리자 경로 반복 접근",
      evidence: [1],
      confidence: "중간",
      confidence_reason: "401 응답 반복",
    });
    expect(
      await screen.findByText("공부 노트(Markdown)를 내보냈습니다."),
    ).toBeInTheDocument();
  });

  it("exports filtered CSV rows and scenario Markdown note with active filters & viewed glossary terms", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");

    // Open a glossary tooltip to record a viewed term
    const table = screen.getByRole("table");
    await user.click(within(table).getByRole("button", { name: "종류 용어 설명" }));
    expect(screen.getByRole("tooltip")).toBeInTheDocument();

    // Filter down to only 203.0.113.50 (1 event)
    const searchInput = screen.getByLabelText("이벤트 검색");
    await user.type(searchInput, "203.0.113.50");
    expect(screen.getByText("이벤트 1건")).toBeInTheDocument();

    // Export CSV
    await user.click(screen.getByRole("button", { name: "내보내기" }));
    await user.click(screen.getByRole("menuitem", { name: "현재 필터 결과 CSV" }));

    await waitFor(() => {
      expect(createObjectUrlMock).toHaveBeenCalledTimes(1);
      expect(anchorClickMock).toHaveBeenCalledTimes(1);
      expect(revokeObjectUrlMock).toHaveBeenCalledWith("blob:mock-download");
    });

    const csvCall = mockFetch.mock.calls.find(([url]) => url === "/api/export/csv");
    expect(csvCall).toBeDefined();
    const csvBody = JSON.parse(String(csvCall?.[1]?.body ?? "{}")) as {
      scenario_id: string | null;
      columns: string[];
      rows: Array<Record<string, string | number | null>>;
    };
    expect(csvBody.scenario_id).toBe("ssh_repeated_fail");
    expect(csvBody.columns).toEqual(["time", "source", "kind", "src_ip", "summary", "raw"]);
    expect(csvBody.rows).toHaveLength(1);
    expect(csvBody.rows[0]).toMatchObject({
      source: "log",
      kind: "sshd_failed",
      src_ip: "203.0.113.50",
    });

    // Export Markdown note for active scenario
    await user.click(screen.getByRole("button", { name: "내보내기" }));
    await user.click(screen.getByRole("menuitem", { name: "공부 노트 (Markdown)" }));

    await waitFor(() => {
      expect(createObjectUrlMock).toHaveBeenCalledTimes(2);
    });

    const noteCall = mockFetch.mock.calls.find(([url]) => url === "/api/export/note");
    const noteBody = JSON.parse(String(noteCall?.[1]?.body ?? "{}")) as {
      scenario_id: string | null;
      filters: string[];
      terms: string[];
    };
    expect(noteBody.scenario_id).toBe("ssh_repeated_fail");
    expect(noteBody.filters).toContain("검색: 203.0.113.50");
    expect(noteBody.terms).toContain("종류");
  });

  it("shows error feedback banner when export fails", async () => {
    const user = userEvent.setup();
    setupMockFetch({
      csvResponse: () => jsonResponse({ detail: "내보내기 대상이 없습니다" }, 400),
    });

    render(<App />);
    await screen.findByText("반복된 로그인 실패 탐지");

    await user.click(screen.getByRole("button", { name: "내보내기" }));
    await user.click(screen.getByRole("menuitem", { name: "현재 필터 결과 CSV" }));

    expect(await screen.findByText("내보내기 대상이 없습니다")).toBeInTheDocument();
    expect(createObjectUrlMock).not.toHaveBeenCalled();
  });
});
