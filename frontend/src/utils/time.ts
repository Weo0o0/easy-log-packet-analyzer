function pad2(value: string): string {
  return value.padStart(2, "0");
}

function zoneParts(ms: number, timeZone: string): Record<string, string> | null {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return null;
  try {
    const parts = new Intl.DateTimeFormat("en-GB", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
      timeZoneName: "short",
    }).formatToParts(date);
    const out: Record<string, string> = {};
    for (const p of parts) {
      if (p.type !== "literal") out[p.type] = p.value;
    }
    return out;
  } catch {
    return null;
  }
}

export function formatClockInZone(ms: number, timeZone: string): string {
  const parts = zoneParts(ms, timeZone);
  if (parts) {
    return `${pad2(parts.hour ?? "00")}:${pad2(parts.minute ?? "00")}:${pad2(parts.second ?? "00")}`;
  }
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "-";
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatDateTimeInZone(ms: number, timeZone: string): string {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "-";
  const parts = zoneParts(ms, timeZone);
  const msPart = date.getUTCMilliseconds();
  const fraction = msPart > 0 ? `.${String(msPart).padStart(3, "0")}` : "";
  if (parts) {
    const zone = parts.timeZoneName ? ` ${parts.timeZoneName}` : "";
    return `${parts.year}-${pad2(parts.month ?? "00")}-${pad2(parts.day ?? "00")} ${pad2(parts.hour ?? "00")}:${pad2(parts.minute ?? "00")}:${pad2(parts.second ?? "00")}${fraction}${zone}`;
  }
  return date.toISOString().replace("T", " ").replace("Z", " UTC");
}

export function formatEpochSeconds(epochSeconds: number, timeZone: string): string {
  return formatDateTimeInZone(epochSeconds * 1000, timeZone);
}

function epochFromRaw(value: string): number | null {
  const trimmed = value.trim();
  if (!/^-?\d+(\.\d+)?$/.test(trimmed)) return null;
  const num = Number(trimmed);
  if (!Number.isFinite(num)) return null;
  const abs = Math.abs(num);
  if (abs >= 1_000_000_000 && abs < 100_000_000_000) return num; // seconds
  if (abs >= 100_000_000_000) return num / 1000; // milliseconds
  return null;
}

function formatFraction(raw: string): string | null {
  const match = raw.trim().match(/\.(\d+)$/);
  if (!match) return null;
  return match[1].slice(0, 6);
}

export function formatWhenInZone(when: string | null, timeZone: string): string {
  if (!when) return "-";
  const ms = Date.parse(when);
  if (Number.isFinite(ms)) return formatClockInZone(ms, timeZone);
  const match = /T(\d{2}:\d{2}:\d{2})/.exec(when);
  return match ? match[1] : when;
}

export function formatRecordTime(when: string | null, timeZone: string): { primary: string; secondary: string | null } {
  if (!when) return { primary: "-", secondary: null };
  const isoMs = Date.parse(when);
  if (Number.isFinite(isoMs)) {
    const primary = formatDateTimeInZone(isoMs, timeZone);
    const epoch = (isoMs / 1000).toFixed(3).replace(/\.?0+$/, "");
    return { primary, secondary: `epoch ${epoch}` };
  }

  const epochSeconds = epochFromRaw(when);
  if (epochSeconds !== null) {
    const primary = formatDateTimeInZone(epochSeconds * 1000, timeZone);
    return { primary, secondary: `epoch ${when.trim()}` };
  }

  return { primary: when, secondary: null };
}
