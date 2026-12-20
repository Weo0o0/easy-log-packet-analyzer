export function formatClockInZone(ms: number, timeZone: string): string {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "-";
  try {
    const parts = new Intl.DateTimeFormat("en-GB", {
      timeZone,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    }).formatToParts(date);
    const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "00";
    return `${get("hour")}:${get("minute")}:${get("second")}`;
  } catch {
    const hh = String(date.getUTCHours()).padStart(2, "0");
    const mm = String(date.getUTCMinutes()).padStart(2, "0");
    const ss = String(date.getUTCSeconds()).padStart(2, "0");
    return `${hh}:${mm}:${ss}`;
  }
}

export function formatWhenInZone(when: string | null, timeZone: string): string {
  if (!when) return "-";
  const ms = Date.parse(when);
  if (Number.isFinite(ms)) return formatClockInZone(ms, timeZone);
  const match = /T(\d{2}:\d{2}:\d{2})/.exec(when);
  return match ? match[1] : when;
}
