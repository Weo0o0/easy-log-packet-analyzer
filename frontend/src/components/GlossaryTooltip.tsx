import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type MouseEvent,
} from "react";
import { lookupGlossaryTerm, type GlossaryMap } from "../utils/glossary";

export interface GlossaryTooltipProps {
  text: string;
  term?: string;
  glossary: GlossaryMap;
  mono?: boolean;
  align?: "left" | "right";
  className?: string;
}

const wrapperStyle: CSSProperties = {
  position: "relative",
  display: "inline-flex",
  alignItems: "center",
  gap: "4px",
  maxWidth: "100%",
  verticalAlign: "middle",
  wordBreak: "keep-all",
};

const monoTextStyle: CSSProperties = {
  fontFamily: "var(--font-mono)",
  wordBreak: "normal",
};

const triggerBaseStyle: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  width: "16px",
  height: "16px",
  padding: 0,
  flexShrink: 0,
  borderRadius: "50%",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  color: "var(--text-secondary)",
  fontFamily: "var(--font-mono)",
  fontSize: "10px",
  fontWeight: 700,
  lineHeight: 1,
};

const triggerActiveStyle: CSSProperties = {
  ...triggerBaseStyle,
  backgroundColor: "var(--accent-surface)",
  border: "1px solid var(--accent)",
  color: "var(--text-primary)",
};

const popoverStyle: CSSProperties = {
  position: "absolute",
  top: "calc(100% + 6px)",
  left: 0,
  zIndex: 40,
  minWidth: "220px",
  maxWidth: "300px",
  padding: "10px 12px",
  backgroundColor: "var(--bg-elevated)",
  border: "var(--border)",
  borderRadius: "var(--radius)",
  color: "var(--text-primary)",
  fontFamily: "var(--font-sans)",
  fontSize: "12px",
  fontWeight: 400,
  lineHeight: 1.45,
  textAlign: "left",
  whiteSpace: "normal",
  wordBreak: "keep-all",
};

const popoverHeaderStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
  marginBottom: "6px",
};

const popoverTermStyle: CSSProperties = {
  fontSize: "12px",
  fontWeight: 700,
  color: "var(--text-primary)",
};

const categoryBadgeStyle: CSSProperties = {
  display: "inline-block",
  padding: "1px 6px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-panel)",
  color: "var(--text-secondary)",
  fontSize: "11px",
  fontWeight: 500,
  flexShrink: 0,
};

const meaningStyle: CSSProperties = {
  margin: 0,
  color: "var(--text-primary)",
  fontSize: "12px",
  lineHeight: 1.45,
};

const analogyStyle: CSSProperties = {
  margin: "6px 0 0 0",
  paddingTop: "6px",
  borderTop: "var(--border)",
  color: "var(--text-secondary)",
  fontSize: "11px",
  lineHeight: 1.45,
};

const analogyLabelStyle: CSSProperties = {
  color: "var(--accent)",
  fontWeight: 600,
  marginRight: "4px",
};

export function GlossaryTooltip({
  text,
  term,
  glossary,
  mono = false,
  align = "left",
  className,
}: GlossaryTooltipProps) {
  const [pinned, setPinned] = useState(false);
  const [hovered, setHovered] = useState(false);
  const containerRef = useRef<HTMLSpanElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const popoverId = useId();

  const match = useMemo(
    () => lookupGlossaryTerm(term ?? text, glossary),
    [term, text, glossary],
  );

  const isOpen = Boolean(match) && (pinned || hovered);

  useEffect(() => {
    if (!isOpen || !match) return;
    window.dispatchEvent(
      new CustomEvent<string>("elpa:glossary-viewed", { detail: match.term }),
    );
  }, [isOpen, match]);

  useEffect(() => {
    if (!isOpen) {
      return;
    }

    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape") {
        return;
      }
      setPinned(false);
      setHovered(false);
      if (
        containerRef.current &&
        document.activeElement instanceof Node &&
        containerRef.current.contains(document.activeElement)
      ) {
        buttonRef.current?.focus();
      }
    };

    const handlePointerDown = (event: globalThis.MouseEvent) => {
      const target = event.target;
      if (
        containerRef.current &&
        target instanceof Node &&
        !containerRef.current.contains(target)
      ) {
        setPinned(false);
        setHovered(false);
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    document.addEventListener("mousedown", handlePointerDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      document.removeEventListener("mousedown", handlePointerDown);
    };
  }, [isOpen]);

  if (!match) {
    return (
      <span className={className} style={mono ? monoTextStyle : undefined}>
        {text}
      </span>
    );
  }

  const handleToggleClick = (event: MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    setPinned((prev) => !prev);
  };

  const handleButtonKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "Escape" && isOpen) {
      event.stopPropagation();
      setPinned(false);
      setHovered(false);
      return;
    }
    if (event.key === "Enter" || event.key === " ") {
      // Prevent ancestor clickable rows (e.g. table tr) from handling the key.
      event.stopPropagation();
    }
  };

  return (
    <span
      ref={containerRef}
      className={className ? `glossary-tooltip ${className}` : "glossary-tooltip"}
      style={wrapperStyle}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
    >
      <span style={mono ? monoTextStyle : undefined}>{text}</span>
      <button
        ref={buttonRef}
        type="button"
        className="glossary-tooltip__trigger"
        aria-label={`${match.term} 용어 설명`}
        aria-expanded={isOpen}
        aria-controls={popoverId}
        aria-describedby={isOpen ? popoverId : undefined}
        onClick={handleToggleClick}
        onKeyDown={handleButtonKeyDown}
        style={isOpen ? triggerActiveStyle : triggerBaseStyle}
      >
        ?
      </button>

      {isOpen && (
        <span
          id={popoverId}
          role="tooltip"
          className="glossary-tooltip__popover"
          style={
            align === "right"
              ? { ...popoverStyle, left: "auto", right: 0 }
              : popoverStyle
          }
          onClick={(event) => event.stopPropagation()}
        >
          <span style={popoverHeaderStyle}>
            <span style={popoverTermStyle}>{match.term}</span>
            {match.entry.분류 && (
              <span style={categoryBadgeStyle}>{match.entry.분류}</span>
            )}
          </span>
          <p style={meaningStyle}>{match.entry.뜻}</p>
          {match.entry.비유 && (
            <p style={analogyStyle}>
              <span style={analogyLabelStyle}>비유</span>
              <span>{match.entry.비유}</span>
            </p>
          )}
        </span>
      )}
    </span>
  );
}

export default GlossaryTooltip;
