// Accounts of one LLM backend: profiles that share an account_group label. The label
// is display only — it never changes which profile a call uses.

import { t } from "@/i18n";
import type { LLMPoolMember, LLMProfile } from "@/lib/types";

export function isLocalBaseUrl(raw?: string): boolean {
  if (!raw) return false;
  try {
    const u = new URL(raw.trim());
    const h = u.hostname.toLowerCase();
    if (h === "localhost" || h.endsWith(".localhost") || h === "127.0.0.1" || h === "::1" || h === "[::1]") {
      return true;
    }
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h);
  } catch {
    return false;
  }
}

export function cooldownText(secs: number) {
  if (secs <= 0) return "";
  if (secs < 60) return t("{n}s", { n: secs });
  return t("{n}min", { n: Math.ceil(secs / 60) });
}

const HEALTH_OK = "border-emerald-500/50 text-emerald-600 dark:text-emerald-400";
const HEALTH_WARN = "border-amber-500/50 text-amber-600 dark:text-amber-400";
const HEALTH_BAD = "border-destructive/50 text-destructive";

// state: "ok" and "degraded" profiles still take calls; "tripped" and "nokey" ones do not.
export type Health = { state: "ok" | "degraded" | "tripped" | "nokey"; label: string; cls: string; hint?: string };

// The "healthy or not" badge a profile shows on its card. A profile without a Key cannot send any request at all — say that before the breaker;
// the exception is Ollama and local/LAN OpenAI-compatible servers, which are callable without a key. The other states come from the pool's breaker
// records (with polling off no new records appear, so "healthy" = no known failure).
export function healthOf(p: LLMProfile, m?: LLMPoolMember): Health {
  const keylessOK =
    p.format === "ollama" ||
    p.format === "subscription" ||
    ((p.format === "openai" || p.format === "openai-responses") && isLocalBaseUrl(p.base_url));
  if (!p.api_key_hint && !keylessOK) {
    return {
      state: "nokey",
      label: t("No Key configured"),
      cls: "border-muted-foreground/40 text-muted-foreground",
      hint: t("No API Key set; cannot be called"),
    };
  }
  if (m?.state === "tripped") {
    return {
      state: "tripped",
      label:
        m.cooldown_secs > 0 ? t("Tripped · {cooldown}", { cooldown: cooldownText(m.cooldown_secs) }) : t("Tripped"),
      cls: HEALTH_BAD,
      hint: m.last_error,
    };
  }
  if (m?.state === "degraded") {
    return {
      state: "degraded",
      label: t("Degraded · failed {count} times", { count: m.fails }),
      cls: HEALTH_WARN,
      hint: m.last_error,
    };
  }
  return { state: "ok", label: t("Healthy"), cls: HEALTH_OK };
}

// One badge for all accounts of a backend: how many can take a call right now. The hint names the ones with a problem.
export function combinedHealth(
  accounts: LLMProfile[],
  members: Map<string, LLMPoolMember>,
): { label: string; cls: string; hint?: string } {
  const all = accounts.map((p) => ({ name: p.name, health: healthOf(p, members.get(p.id)) }));
  const ready = all.filter(({ health }) => health.state === "ok" || health.state === "degraded").length;
  const problems = all.filter(({ health }) => health.state !== "ok");
  return {
    label: t("{ready}/{total} ready", { ready, total: all.length }),
    cls: problems.length === 0 ? HEALTH_OK : ready > 0 ? HEALTH_WARN : HEALTH_BAD,
    hint: problems.map(({ name, health }) => `${name}: ${health.label}`).join("\n") || undefined,
  };
}

// Card order: the active profile first, then pool priority (0 = highest), then age.
function compareProfiles(a: LLMProfile, b: LLMProfile): number {
  if (a.is_default !== b.is_default) return a.is_default ? -1 : 1;
  return (a.priority ?? 0) - (b.priority ?? 0) || Number(a.id) - Number(b.id);
}

export type Backend = { group: string; accounts: LLMProfile[] };

// Splits the profiles into backends (one per account_group, even with a single account)
// and the ungrouped rest. The backend holding the active profile comes first.
export function groupProfiles(profiles: LLMProfile[]): { backends: Backend[]; ungrouped: LLMProfile[] } {
  const byGroup = new Map<string, LLMProfile[]>();
  const ungrouped: LLMProfile[] = [];
  for (const p of [...profiles].sort(compareProfiles)) {
    const group = p.account_group?.trim();
    if (!group) ungrouped.push(p);
    else if (byGroup.has(group)) byGroup.get(group)?.push(p);
    else byGroup.set(group, [p]);
  }
  return { backends: [...byGroup].map(([group, accounts]) => ({ group, accounts })), ungrouped };
}

// Profile names are unique, so another account of "Claude" becomes "Claude #2", then "Claude #3".
export function nextAccountName(name: string, taken: Iterable<string>): string {
  const used = new Set(taken);
  const base = name.replace(/ #\d+$/, "");
  let n = 2;
  while (used.has(`${base} #${n}`)) n++;
  return `${base} #${n}`;
}
