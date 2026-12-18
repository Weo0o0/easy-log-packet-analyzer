import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import {
  searchGlossary,
  type GlossaryMap,
  type GlossaryMatch,
} from "../utils/glossary";

export interface GlossaryDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  glossary: GlossaryMap;
  loading?: boolean;
  error?: string | null;
  onOpen?: () => void;
}

const ALL_CATEGORY = "전체";
const UNCATEGORIZED = "기타";
const ASCII_CODE_RE = /^[A-Za-z0-9._:/-]+$/;
const FOCUSABLE_SELECTOR =
  'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

const rootOverlayStyle: CSSProperties = {
  position: "fixed",
  inset: 0,
  zIndex: 50,
  display: "flex",
  justifyContent: "flex-end",
  wordBreak: "keep-all",
};

const backdropStyle: CSSProperties = {
  position: "absolute",
  inset: 0,
  backgroundColor: "var(--bg-base, var(--bg-app))",
  opacity: 0.72,
};

const drawerStyle: CSSProperties = {
  position: "relative",
  zIndex: 1,
  width: "min(440px, 100vw)",
  height: "100%",
  display: "flex",
  flexDirection: "column",
  backgroundColor: "var(--bg-panel)",
  borderLeft: "var(--border)",
  color: "var(--text-primary)",
  fontFamily: "var(--font-sans)",
  wordBreak: "keep-all",
};

const headerStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
  padding: "12px 14px",
  borderBottom: "var(--border)",
  flexShrink: 0,
};

const titleGroupStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "8px",
  minWidth: 0,
};

const titleStyle: CSSProperties = {
  margin: 0,
  fontSize: "14px",
  fontWeight: 700,
  color: "var(--text-primary)",
};

const countBadgeStyle: CSSProperties = {
  padding: "1px 7px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  color: "var(--text-secondary)",
  fontFamily: "var(--font-mono)",
  fontSize: "11px",
};

const headerRightStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "6px",
  flexShrink: 0,
};

const kbdStyle: CSSProperties = {
  padding: "2px 6px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-base, var(--bg-app))",
  color: "var(--text-muted)",
  fontFamily: "var(--font-mono)",
  fontSize: "11px",
};

const closeBtnStyle: CSSProperties = {
  padding: "4px 10px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  color: "var(--text-primary)",
  fontSize: "12px",
};

const controlsStyle: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: "8px",
  padding: "10px 14px",
  borderBottom: "var(--border)",
  flexShrink: 0,
};

const searchRowStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "6px",
};

const searchInputStyle: CSSProperties = {
  flex: 1,
  minWidth: 0,
  height: "32px",
  padding: "0 10px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-base, var(--bg-app))",
  color: "var(--text-primary)",
  fontSize: "12px",
};

const clearBtnStyle: CSSProperties = {
  height: "32px",
  padding: "0 10px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  color: "var(--text-secondary)",
  fontSize: "12px",
  flexShrink: 0,
};

const categoryBarStyle: CSSProperties = {
  display: "flex",
  flexWrap: "wrap",
  gap: "6px",
};

const categoryBtnStyle: CSSProperties = {
  padding: "3px 8px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-base, var(--bg-app))",
  color: "var(--text-secondary)",
  fontSize: "11px",
};

const categoryBtnActiveStyle: CSSProperties = {
  ...categoryBtnStyle,
  backgroundColor: "var(--accent-surface)",
  border: "1px solid var(--accent)",
  color: "var(--text-primary)",
  fontWeight: 600,
};

const bodyStyle: CSSProperties = {
  flex: 1,
  minHeight: 0,
  overflowY: "auto",
  padding: "12px 14px",
  display: "flex",
  flexDirection: "column",
  gap: "14px",
};

const statusBoxStyle: CSSProperties = {
  padding: "12px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  color: "var(--text-secondary)",
  fontSize: "12px",
};

const errorBoxStyle: CSSProperties = {
  ...statusBoxStyle,
  border: "1px solid var(--status-danger)",
  color: "var(--text-primary)",
};

const groupHeadingStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  margin: "0 0 6px 0",
  fontSize: "11px",
  fontWeight: 600,
  color: "var(--text-muted)",
};

const listStyle: CSSProperties = {
  listStyle: "none",
  margin: 0,
  padding: 0,
  display: "flex",
  flexDirection: "column",
  gap: "6px",
};

const cardStyle: CSSProperties = {
  padding: "9px 10px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-elevated)",
  display: "flex",
  flexDirection: "column",
  gap: "4px",
};

const cardHeaderStyle: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "8px",
};

const termLabelStyle: CSSProperties = {
  fontSize: "13px",
  fontWeight: 700,
  color: "var(--text-primary)",
};

const termMonoStyle: CSSProperties = {
  ...termLabelStyle,
  fontFamily: "var(--font-mono)",
  wordBreak: "normal",
};

const cardCategoryStyle: CSSProperties = {
  padding: "1px 6px",
  borderRadius: "var(--radius)",
  border: "var(--border)",
  backgroundColor: "var(--bg-panel)",
  color: "var(--text-secondary)",
  fontSize: "11px",
  flexShrink: 0,
};

const meaningTextStyle: CSSProperties = {
  margin: 0,
  fontSize: "12px",
  lineHeight: 1.45,
  color: "var(--text-primary)",
};

const analogyTextStyle: CSSProperties = {
  margin: "2px 0 0 0",
  fontSize: "11px",
  lineHeight: 1.45,
  color: "var(--text-secondary)",
};

const analogyPrefixStyle: CSSProperties = {
  color: "var(--accent)",
  fontWeight: 600,
  marginRight: "4px",
};

function categoryOf(match: GlossaryMatch): string {
  return match.entry.분류.trim() || UNCATEGORIZED;
}

export function GlossaryDrawer({
  isOpen,
  onClose,
  glossary,
  loading = false,
  error = null,
  onOpen,
}: GlossaryDrawerProps) {
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState(ALL_CATEGORY);
  const titleId = useId();
  const searchInputId = useId();
  const drawerRef = useRef<HTMLElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  // Global Cmd+K / Ctrl+K toggle and Escape close handling.
  useEffect(() => {
    const handleGlobalKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.defaultPrevented) {
        return;
      }
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        if (isOpen) {
          event.preventDefault();
          onClose();
        } else if (onOpen) {
          event.preventDefault();
          onOpen();
        }
        return;
      }

      if (isOpen && event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };

    document.addEventListener("keydown", handleGlobalKeyDown);
    return () => {
      document.removeEventListener("keydown", handleGlobalKeyDown);
    };
  }, [isOpen, onClose, onOpen]);

  // Focus management: focus search input on open, restore previous focus on close.
  useEffect(() => {
    if (isOpen && !wasOpenRef.current) {
      previousFocusRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      searchInputRef.current?.focus();
    } else if (!isOpen && wasOpenRef.current) {
      const prev = previousFocusRef.current;
      previousFocusRef.current = null;
      if (prev && prev.isConnected) {
        prev.focus();
      }
    }
    wasOpenRef.current = isOpen;
  }, [isOpen]);

  const categories = useMemo(() => {
    const unique = new Set<string>();
    for (const entry of Object.values(glossary)) {
      if (entry) {
        unique.add(entry.분류.trim() || UNCATEGORIZED);
      }
    }
    const sorted = Array.from(unique).sort((a, b) => {
      if (a === UNCATEGORIZED) return 1;
      if (b === UNCATEGORIZED) return -1;
      return a.localeCompare(b, "ko");
    });
    return [ALL_CATEGORY, ...sorted];
  }, [glossary]);

  const activeCategory = categories.includes(selectedCategory)
    ? selectedCategory
    : ALL_CATEGORY;

  const filteredMatches = useMemo(() => {
    const matches = searchGlossary(query, glossary);
    if (activeCategory === ALL_CATEGORY) {
      return matches;
    }
    return matches.filter((item) => categoryOf(item) === activeCategory);
  }, [query, glossary, activeCategory]);

  useEffect(() => {
    if (!isOpen || !query.trim() || filteredMatches.length === 0) return;
    for (const item of filteredMatches.slice(0, 5)) {
      window.dispatchEvent(
        new CustomEvent<string>("elpa:glossary-viewed", { detail: item.term }),
      );
    }
  }, [isOpen, query, filteredMatches]);

  const groupedMatches = useMemo(() => {
    const groups = new Map<string, GlossaryMatch[]>();
    for (const item of filteredMatches) {
      const cat = categoryOf(item);
      const list = groups.get(cat);
      if (list) {
        list.push(item);
      } else {
        groups.set(cat, [item]);
      }
    }
    return Array.from(groups.entries()).sort(([a], [b]) => {
      if (a === UNCATEGORIZED) return 1;
      if (b === UNCATEGORIZED) return -1;
      return a.localeCompare(b, "ko");
    });
  }, [filteredMatches]);

  if (!isOpen) {
    return null;
  }

  const handleDrawerKeyDown = (event: ReactKeyboardEvent<HTMLElement>) => {
    if (event.key !== "Tab" || !drawerRef.current) {
      return;
    }

    const focusables = Array.from(
      drawerRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
    );
    if (focusables.length === 0) {
      return;
    }

    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const current = document.activeElement;

    if (event.shiftKey) {
      if (current === first || !drawerRef.current.contains(current)) {
        event.preventDefault();
        last.focus();
      }
    } else if (current === last || !drawerRef.current.contains(current)) {
      event.preventDefault();
      first.focus();
    }
  };

  return (
    <div className="glossary-drawer-overlay" style={rootOverlayStyle}>
      <div
        className="glossary-drawer-backdrop"
        aria-hidden="true"
        data-testid="glossary-drawer-backdrop"
        style={backdropStyle}
        onClick={onClose}
      />

      <aside
        ref={drawerRef}
        className="glossary-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        style={drawerStyle}
        onKeyDown={handleDrawerKeyDown}
      >
        <div style={headerStyle}>
          <div style={titleGroupStyle}>
            <h2 id={titleId} style={titleStyle}>
              용어 사전
            </h2>
            <span style={countBadgeStyle}>{filteredMatches.length}개</span>
          </div>
          <div style={headerRightStyle}>
            <span style={kbdStyle} aria-hidden="true">
              ESC
            </span>
            <button
              type="button"
              className="glossary-drawer__close"
              aria-label="용어 사전 닫기"
              onClick={onClose}
              style={closeBtnStyle}
            >
              닫기
            </button>
          </div>
        </div>

        <div style={controlsStyle}>
          <div style={searchRowStyle}>
            <input
              ref={searchInputRef}
              id={searchInputId}
              type="search"
              className="glossary-drawer__search"
              aria-label="용어 검색"
              placeholder="용어, 분류, 설명으로 검색..."
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              style={searchInputStyle}
            />
            {query && (
              <button
                type="button"
                aria-label="검색어 지우기"
                onClick={() => {
                  setQuery("");
                  searchInputRef.current?.focus();
                }}
                style={clearBtnStyle}
              >
                지우기
              </button>
            )}
          </div>

          {categories.length > 2 && (
            <div
              role="group"
              aria-label="용어 분류 필터"
              style={categoryBarStyle}
            >
              {categories.map((category) => {
                const isSelected = activeCategory === category;
                return (
                  <button
                    key={category}
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => setSelectedCategory(category)}
                    style={
                      isSelected ? categoryBtnActiveStyle : categoryBtnStyle
                    }
                  >
                    {category}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div style={bodyStyle}>
          {loading ? (
            <div role="status" style={statusBoxStyle}>
              용어 사전을 불러오는 중입니다...
            </div>
          ) : error ? (
            <div role="alert" style={errorBoxStyle}>
              용어 사전을 불러오지 못했습니다: {error}
            </div>
          ) : groupedMatches.length === 0 ? (
            <div role="status" style={statusBoxStyle}>
              {query.trim()
                ? "검색 조건에 맞는 용어가 없습니다."
                : "표시할 용어가 없습니다."}
            </div>
          ) : (
            groupedMatches.map(([category, items]) => (
              <section key={category} aria-label={`${category} 용어 목록`}>
                <h3 style={groupHeadingStyle}>
                  <span>{category}</span>
                  <span style={{ fontFamily: "var(--font-mono)" }}>
                    {items.length}
                  </span>
                </h3>
                <ul style={listStyle}>
                  {items.map(({ term, entry }) => {
                    const isCode = ASCII_CODE_RE.test(term);
                    return (
                      <li key={term} style={cardStyle}>
                        <div style={cardHeaderStyle}>
                          <span style={isCode ? termMonoStyle : termLabelStyle}>
                            {term}
                          </span>
                          {entry.분류 && (
                            <span style={cardCategoryStyle}>{entry.분류}</span>
                          )}
                        </div>
                        <p style={meaningTextStyle}>{entry.뜻}</p>
                        {entry.비유 && (
                          <p style={analogyTextStyle}>
                            <span style={analogyPrefixStyle}>비유</span>
                            <span>{entry.비유}</span>
                          </p>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))
          )}
        </div>
      </aside>
    </div>
  );
}

export default GlossaryDrawer;
