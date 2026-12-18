import type { GlossaryEntry, GlossaryMap } from "../types/api";

export type { GlossaryEntry, GlossaryMap };

export interface GlossaryMatch {
  term: string;
  entry: GlossaryEntry;
}

const WORD_CHAR_RE = /[\p{L}\p{N}]/u;

function isWordChar(ch: string | undefined): boolean {
  return ch !== undefined && WORD_CHAR_RE.test(ch);
}

/**
 * Find the first occurrence of `needle` inside `haystack` (case-insensitive)
 * that sits on a token boundary: the preceding character must be absent or a
 * delimiter (non-letter/non-number), and when `requireEndBoundary` is true,
 * the following character must also be absent or a delimiter.
 */
function findBoundaryMatchIndex(
  haystack: string,
  needle: string,
  requireEndBoundary: boolean,
): number {
  if (!haystack || !needle || needle.length > haystack.length) {
    return -1;
  }

  const lowerHaystack = haystack.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  let fromIndex = 0;

  while (fromIndex <= lowerHaystack.length - lowerNeedle.length) {
    const idx = lowerHaystack.indexOf(lowerNeedle, fromIndex);
    if (idx === -1) {
      return -1;
    }

    const end = idx + lowerNeedle.length;
    const leftOk = idx === 0 || !isWordChar(haystack[idx - 1]);
    const rightOk =
      !requireEndBoundary || end === haystack.length || !isWordChar(haystack[end]);

    if (leftOk && rightOk) {
      return idx;
    }

    fromIndex = idx + 1;
  }

  return -1;
}

/**
 * Exact case-insensitive glossary key lookup (no boundary substring matching).
 */
export function lookupExactGlossaryTerm(
  token: string,
  glossary: GlossaryMap,
): GlossaryMatch | null {
  if (!token || !glossary) {
    return null;
  }

  const trimmed = token.trim();
  if (!trimmed) {
    return null;
  }

  if (Object.prototype.hasOwnProperty.call(glossary, trimmed)) {
    const exactEntry = glossary[trimmed];
    if (exactEntry) {
      return { term: trimmed, entry: exactEntry };
    }
  }

  const lowerToken = trimmed.toLowerCase();
  for (const key of Object.keys(glossary)) {
    if (key.length > 0 && key.toLowerCase() === lowerToken) {
      return { term: key, entry: glossary[key] };
    }
  }

  return null;
}

/**
 * Look up a glossary term by exact match or strict token-boundary match.
 * Never performs naive substring matching (e.g. "비밀번호" will never match "번호").
 */
export function lookupGlossaryTerm(
  token: string,
  glossary: GlossaryMap,
): GlossaryMatch | null {
  if (!token || !glossary) {
    return null;
  }

  const trimmed = token.trim();
  if (!trimmed) {
    return null;
  }

  if (Object.prototype.hasOwnProperty.call(glossary, trimmed)) {
    const exactEntry = glossary[trimmed];
    if (exactEntry) {
      return { term: trimmed, entry: exactEntry };
    }
  }

  const lowerToken = trimmed.toLowerCase();
  const keys = Object.keys(glossary).filter((key) => key.length > 0);

  for (const key of keys) {
    if (key.toLowerCase() === lowerToken) {
      return { term: key, entry: glossary[key] };
    }
  }

  // Longer terms win over shorter ones (e.g. "출발지:포트" before "출발지");
  // on equal length, prefer the earliest token boundary match in the input.
  keys.sort((a, b) => b.length - a.length);

  let bestMatch: { term: string; length: number; index: number } | null = null;
  for (const key of keys) {
    if (bestMatch && key.length < bestMatch.length) {
      break;
    }
    const idx = findBoundaryMatchIndex(trimmed, key, true);
    if (idx === -1) {
      continue;
    }
    if (!bestMatch || idx < bestMatch.index) {
      bestMatch = { term: key, length: key.length, index: idx };
    }
  }

  if (!bestMatch) {
    return null;
  }

  return { term: bestMatch.term, entry: glossary[bestMatch.term] };
}

function scoreTokenAgainstEntry(
  queryToken: string,
  term: string,
  entry: GlossaryEntry,
): number {
  const lowerToken = queryToken.toLowerCase();
  if (term.toLowerCase() === lowerToken) {
    return 100;
  }
  if (findBoundaryMatchIndex(term, queryToken, true) !== -1) {
    return 80;
  }
  if (findBoundaryMatchIndex(term, queryToken, false) !== -1) {
    return 70;
  }
  if (findBoundaryMatchIndex(entry.분류, queryToken, true) !== -1) {
    return 50;
  }
  if (findBoundaryMatchIndex(entry.분류, queryToken, false) !== -1) {
    return 45;
  }
  if (findBoundaryMatchIndex(entry.뜻, queryToken, true) !== -1) {
    return 35;
  }
  if (findBoundaryMatchIndex(entry.뜻, queryToken, false) !== -1) {
    return 30;
  }
  if (findBoundaryMatchIndex(entry.비유, queryToken, true) !== -1) {
    return 25;
  }
  if (findBoundaryMatchIndex(entry.비유, queryToken, false) !== -1) {
    return 20;
  }
  return 0;
}

/**
 * Search glossary entries using token-boundary / token-prefix matching
 * across term, category(분류), meaning(뜻), and analogy(비유).
 * Never matches inside the middle of a word.
 */
export function searchGlossary(
  query: string,
  glossary: GlossaryMap,
): GlossaryMatch[] {
  if (!glossary) {
    return [];
  }

  const entries = Object.entries(glossary)
    .filter(([term, entry]) => term.trim().length > 0 && Boolean(entry))
    .map(([term, entry]) => ({ term, entry }));

  const trimmed = query.trim();
  if (!trimmed) {
    return entries.sort((a, b) => a.term.localeCompare(b.term, "ko"));
  }

  const tokens = trimmed.split(/\s+/).filter(Boolean);
  const scored: Array<{ match: GlossaryMatch; score: number }> = [];

  for (const item of entries) {
    let totalScore = 0;
    let allMatched = true;

    for (const token of tokens) {
      const tokenScore = scoreTokenAgainstEntry(token, item.term, item.entry);
      if (tokenScore === 0) {
        allMatched = false;
        break;
      }
      totalScore += tokenScore;
    }

    if (allMatched) {
      scored.push({ match: item, score: totalScore });
    }
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) {
      return b.score - a.score;
    }
    return a.match.term.localeCompare(b.match.term, "ko");
  });

  return scored.map((item) => item.match);
}
