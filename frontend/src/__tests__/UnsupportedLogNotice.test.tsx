import { vi, describe, it, expect } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import UnsupportedLogNotice from "../components/UnsupportedLogNotice";
import type { UnsupportedLogNotice as UnsupportedLogNoticeData } from "../types/api";

const mockNotice: UnsupportedLogNoticeData = {
  reason_code: "missing_timestamp",
  reason: "줄에 날짜·시각이 없어 지원하는 로그 형식으로 읽을 수 없습니다.",
  preview_lines: ['INFO:     127.0.0.1:59722 - "GET /books HTTP/1.1" 200 OK'],
  preview_truncated: false,
};

function renderNotice(notice: UnsupportedLogNoticeData = mockNotice, logName: string | null = "uvicorn.log") {
  const onUploadAnother = vi.fn();
  const onResetToDefaultScenario = vi.fn();
  const result = render(
    <UnsupportedLogNotice
      notice={notice}
      logName={logName}
      onUploadAnother={onUploadAnother}
      onResetToDefaultScenario={onResetToDefaultScenario}
    />,
  );
  return { ...result, onUploadAnother, onResetToDefaultScenario };
}

describe("UnsupportedLogNotice", () => {
  it("shows a short title, the reason, and the log file name", () => {
    renderNotice();
    expect(screen.getByText("이 로그 파일은 읽을 수 있는 줄이 없습니다")).toBeInTheDocument();
    expect(screen.getByText(mockNotice.reason)).toBeInTheDocument();
    expect(screen.getByText(/uvicorn\.log/)).toBeInTheDocument();
  });

  it("lists the four supported formats with documentation IP examples only", () => {
    const { container } = renderNotice();
    for (const name of ["Linux auth.log (sshd)", "Apache/Nginx access.log", "Windows .evtx", "패킷 .pcap / .pcapng"]) {
      expect(screen.getByText(name)).toBeInTheDocument();
    }
    const text = container.querySelector(".unsupported-log__formats-list")?.textContent ?? "";
    const ips = text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [];
    for (const ip of ips) {
      expect(ip.startsWith("192.0.2.") || ip.startsWith("203.0.113.")).toBe(true);
    }
  });

  it("renders preview lines", () => {
    const { container } = renderNotice();
    const lines = container.querySelectorAll(".unsupported-log__preview-line");
    expect(lines).toHaveLength(1);
    expect(lines[0].textContent).toBe(mockNotice.preview_lines[0]);
  });

  it("shows an empty hint when there is no preview", () => {
    renderNotice({ ...mockNotice, preview_lines: [] });
    expect(screen.getByText("미리볼 원문이 없습니다.")).toBeInTheDocument();
  });

  it("shows a truncated hint when preview_truncated is true", () => {
    renderNotice({ ...mockNotice, preview_truncated: true });
    expect(screen.getByText("원문 앞부분 일부만 표시합니다.")).toBeInTheDocument();
  });

  it("renders a script tag as literal text without creating a script element", () => {
    const { container } = renderNotice({
      ...mockNotice,
      preview_lines: ["<script>alert(1)<\/script>", "<img src=x onerror=alert(2)>"],
    });
    const lines = container.querySelectorAll(".unsupported-log__preview-line");
    expect(lines[0].textContent).toBe("<script>alert(1)<\/script>");
    expect(lines[1].textContent).toBe("<img src=x onerror=alert(2)>");
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
  });

  it("opens the upload dialog from '다른 파일 올리기'", () => {
    const { onUploadAnother, onResetToDefaultScenario } = renderNotice();
    fireEvent.click(screen.getByRole("button", { name: "다른 파일 올리기" }));
    expect(onUploadAnother).toHaveBeenCalledTimes(1);
    expect(onResetToDefaultScenario).not.toHaveBeenCalled();
  });

  it("returns to the default scenario from '기본 예시 시나리오로 돌아가기'", () => {
    const { onUploadAnother, onResetToDefaultScenario } = renderNotice();
    fireEvent.click(screen.getByRole("button", { name: "기본 예시 시나리오로 돌아가기" }));
    expect(onResetToDefaultScenario).toHaveBeenCalledTimes(1);
    expect(onUploadAnother).not.toHaveBeenCalled();
  });
});
