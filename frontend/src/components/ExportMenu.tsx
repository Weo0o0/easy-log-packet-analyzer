import { useEffect, useId, useRef, useState } from "react";

export interface ExportMenuProps {
  disabled?: boolean;
  busy?: boolean;
  onExportCsv?: () => void;
  onExportNote?: () => void;
}

export function ExportMenu({
  disabled = false,
  busy = false,
  onExportCsv,
  onExportNote,
}: ExportMenuProps) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;

    const handleMouseDown = (event: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  const handleCsvClick = () => {
    setOpen(false);
    onExportCsv?.();
  };

  const handleNoteClick = () => {
    setOpen(false);
    onExportNote?.();
  };

  return (
    <div className="export-menu-wrap" ref={wrapRef}>
      <button
        ref={triggerRef}
        type="button"
        className={`topbar__btn${open ? " topbar__btn--active" : ""}`}
        disabled={disabled || busy}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={() => setOpen((prev) => !prev)}
      >
        <span>{busy ? "내보내는 중..." : "내보내기"}</span>
      </button>

      {open && (
        <div
          id={menuId}
          className="export-menu"
          role="menu"
          aria-label="내보내기 메뉴"
        >
          <button
            type="button"
            role="menuitem"
            className="export-menu__item"
            onClick={handleCsvClick}
          >
            <span>현재 필터 결과 CSV</span>
          </button>

          <button
            type="button"
            role="menuitem"
            className="export-menu__item"
            onClick={handleNoteClick}
          >
            <span>공부 노트 (Markdown)</span>
          </button>

          <div className="export-menu__divider" role="separator" />

          <button
            type="button"
            role="menuitem"
            className="export-menu__item export-menu__item--disabled"
            disabled
            aria-disabled="true"
          >
            <span>사건 보고서 (PDF/MD)</span>
            <span className="export-menu__badge">준비 중</span>
          </button>
        </div>
      )}
    </div>
  );
}

export default ExportMenu;
