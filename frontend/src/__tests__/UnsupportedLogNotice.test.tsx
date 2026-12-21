import { vi, describe, it, expect, beforeEach, afterEach } from "vitest";
import { render } from "@testing-library/react";
import { UnsupportedLogNotice } from "../components/UnsupportedLogNotice";
import type { UnsupportedLogNotice as UnsupportedLogNoticeType } from "../types/api";

vi.stubGlobal("fetch", vi.fn());

const mockUnsupportedLog: UnsupportedLogNoticeType = {
  reason_code: "empty",
  reason: "로그에서 파싱할 수 있는 기록이 없습니다.",
  preview_lines: [
    "Mar 10 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50",
  ],
  preview_truncated: false,
  log_name: "auth.log",
};

describe("UnsupportedLogNotice component", () => {
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    vi.clearAllMocks();
    URL.createObjectURL = vi.fn();
    URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  });

  it("renders title, reason, and log name", () => {
    const { container } = render(
      <UnsupportedLogNotice
        notice={mockUnsupportedLog}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    expect(container.querySelector(".unsupported-log__title")).toBeInTheDocument();
    expect(container.querySelector(".unsupported-log__log-name")).toBeInTheDocument();
    expect(
      container.querySelector(".unsupported-log__log-name")?.textContent,
    ).toContain("auth.log");
  });

  it("renders supported log format list (4 types)", () => {
    const { container } = render(
      <UnsupportedLogNotice
        notice={mockUnsupportedLog}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    const formatNames = container.querySelectorAll(
      ".unsupported-log__format-name",
    );
    expect(formatNames).toHaveLength(4);

    const formatExamples = container.querySelectorAll(
      ".unsupported-log__format-example",
    );
    expect(formatExamples).toHaveLength(4);
  });

  it("renders preview lines from preview_lines array", () => {
    const { container } = render(
      <UnsupportedLogNotice
        notice={mockUnsupportedLog}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    const previewLines = container.querySelectorAll(
      ".unsupported-log__preview-line",
    );
    expect(previewLines).toHaveLength(1);
  });

  it("renders '미리볼 원문이 없습니다' when preview_lines is empty", () => {
    const emptyLog: UnsupportedLogNoticeType = {
      ...mockUnsupportedLog,
      preview_lines: [],
    };

    const { container } = render(
      <UnsupportedLogNotice
        notice={emptyLog}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    expect(container.querySelector(".unsupported-log__empty")).toBeInTheDocument();
  });

  it("renders '원문은 일부만 표시합니다' when preview_truncated is true", () => {
    const truncatedLog: UnsupportedLogNoticeType = {
      ...mockUnsupportedLog,
      preview_truncated: true,
    };

    const { container } = render(
      <UnsupportedLogNotice
        notice={truncatedLog}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    expect(container.querySelector(".unsupported-log__hint")).toBeInTheDocument();
  });

  it("shows malicious line as literal text without executing script", () => {
    const maliciousLines = ["<script>alert(1)</script>", "<b>hello</b>"];

    const { container } = render(
      <UnsupportedLogNotice
        notice={{
          ...mockUnsupportedLog,
          preview_lines: maliciousLines,
        }}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    const codeElements = container.querySelectorAll(
      ".unsupported-log__preview-code > .unsupported-log__preview-line",
    );
    const firstLineText = codeElements[0]?.textContent;
    expect(firstLineText).toBe("<script>alert(1)</script>");
    expect(firstLineText).not.toMatch(/<script\s>/i);
  });

  it("renders '다른 파일 올리기' and '기본 예시 시나리오로 돌아가기' buttons", () => {
    const { container } = render(
      <UnsupportedLogNotice
        notice={mockUnsupportedLog}
        onClose={() => {}}
        onResetToDefaultScenario={() => {}}
      />
    );

    const buttons = container.querySelectorAll("button");
    const texts = Array.from(buttons).map((b) => b.textContent?.trim());
    expect(texts).toContain("다른 파일 올리기");
    expect(texts).toContain("기본 예시 시나리오로 돌아가기");
  });
});