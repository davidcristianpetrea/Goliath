"use client";

import { LayersIcon, PlusIcon, StarIcon, Trash2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { formatTokens } from "@/lib/format";
import { type Backend, combinedHealth, healthOf } from "@/lib/llm-accounts";
import type { LLMPoolMember, LLMProfile, ProfileUsage } from "@/lib/types";
import { cn } from "@/lib/utils";

// One backend with its accounts: the profiles that share an account_group. Each row is an ordinary
// profile and offers the same actions as an ungrouped profile's card.
export function BackendCard({
  backend,
  health,
  usage,
  poolOn,
  onAdd,
  onEdit,
  onActivate,
  onRemove,
}: {
  backend: Backend;
  health: Map<string, LLMPoolMember>;
  usage: ProfileUsage[];
  poolOn: boolean;
  onAdd: () => void;
  onEdit: (p: LLMProfile) => void;
  onActivate: (p: LLMProfile) => void;
  onRemove: (p: LLMProfile) => void;
}) {
  const { group, accounts } = backend;
  const combined = combinedHealth(accounts, health);
  const formats = [...new Set(accounts.map((p) => p.format))];
  const names = new Set(accounts.map((p) => p.name));
  const used = usage.filter((u) => names.has(u.profile_name));
  const tokens = used.reduce((sum, u) => sum + u.input_tokens + u.output_tokens, 0);
  const priced = used.filter((u) => u.cost_eur != null);
  const cost = priced.reduce((sum, u) => sum + (u.cost_eur ?? 0), 0);

  return (
    <Card className={cn("gap-0 py-0", accounts.some((p) => p.is_default) && "border-amber-400/50")}>
      <CardContent className="px-0">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3">
          <LayersIcon className="size-4 shrink-0 text-muted-foreground" />
          <h2 className="min-w-0 truncate font-medium text-sm">{group}</h2>
          {formats.map((f) => (
            <Badge key={f} variant="outline" className="uppercase" lang="en">
              {f}
            </Badge>
          ))}
          <span className="text-muted-foreground text-xs">
            {accounts.length === 1 ? t("1 account") : t("{count} accounts", { count: accounts.length })}
          </span>
          {tokens > 0 && (
            <span
              className="text-muted-foreground text-xs"
              title={t(
                "All-time usage recorded under these profile names. The cost covers only accounts that have prices set.",
              )}
            >
              {priced.length > 0
                ? t("{tokens} tokens · {cost} EUR", { tokens: formatTokens(tokens), cost: cost.toFixed(2) })
                : t("{tokens} tokens", { tokens: formatTokens(tokens) })}
            </span>
          )}
          <div className="ml-auto flex items-center gap-2">
            <Badge variant="outline" className={combined.cls} title={combined.hint}>
              {combined.label}
            </Badge>
            <Button size="sm" variant="outline" onClick={onAdd}>
              <PlusIcon /> {t("Add another account")}
            </Button>
          </div>
        </div>

        <ul className="divide-y border-t">
          {accounts.map((p) => {
            const h = healthOf(p, health.get(p.id));
            return (
              <li
                key={p.id}
                className={cn(
                  "flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5 transition-colors hover:bg-muted/40",
                  p.is_default && "bg-amber-400/5",
                )}
              >
                <StarIcon
                  className={cn(
                    "size-4 shrink-0",
                    p.is_default ? "fill-amber-400 text-amber-400" : "text-muted-foreground",
                  )}
                />
                <button
                  type="button"
                  title={t("Edit: {name}", { name: p.name })}
                  onClick={() => onEdit(p)}
                  className="min-w-40 flex-1 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <span className="block truncate font-medium text-sm">{p.name}</span>
                  <span className="flex flex-wrap gap-x-3 text-muted-foreground text-xs">
                    <code className="truncate font-mono">{p.model}</code>
                    {p.api_key_hint && <span>{p.api_key_hint}</span>}
                    {(p.rate_per_second > 0 || p.rate_per_minute > 0) && (
                      <span>{t("{rps}/s · {rpm}/min", { rps: p.rate_per_second, rpm: p.rate_per_minute })}</span>
                    )}
                    {poolOn && (
                      <span>
                        {p.pool_exclude
                          ? t("Excluded from pool")
                          : t("Priority {priority}", { priority: p.priority ?? 0 })}
                      </span>
                    )}
                  </span>
                </button>
                <Badge variant="outline" className={h.cls} title={h.hint}>
                  {h.label}
                </Badge>
                <Button
                  size="sm"
                  variant="outline"
                  className="min-w-28"
                  disabled={p.is_default}
                  onClick={() => onActivate(p)}
                >
                  {p.is_default ? t("Active") : t("Set as active")}
                </Button>
                <Button
                  size="icon-sm"
                  variant="outline"
                  aria-label={t("Delete profile")}
                  title={t("Delete profile")}
                  onClick={() => onRemove(p)}
                >
                  <Trash2Icon className="text-destructive" />
                </Button>
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}
