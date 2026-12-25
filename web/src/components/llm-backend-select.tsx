"use client";

import * as React from "react";

import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

export type BackendOption = {
  id: string | number;
  name: string;
  model: string;
  is_default: boolean;
  account_group?: string;
};

const FOLLOW = "__follow__";

// Picks the LLM profile an agent role is bound to. null = not bound: the role follows the
// task's profile chain, then the active profile. Accounts are listed under their backend.
export function LLMBackendSelect({
  id,
  value,
  onValueChange,
  profiles,
  disabled,
  className,
  "aria-label": ariaLabel,
}: {
  id?: string;
  value: number | null;
  onValueChange: (profileId: number | null) => void;
  profiles: BackendOption[];
  disabled?: boolean;
  className?: string;
  "aria-label"?: string;
}) {
  const active = profiles.find((p) => p.is_default);
  const groups = React.useMemo(() => {
    const byGroup = new Map<string, BackendOption[]>();
    for (const p of profiles) {
      const group = p.account_group ?? "";
      byGroup.set(group, [...(byGroup.get(group) ?? []), p]);
    }
    // Backends first, the ungrouped profiles last.
    return [...byGroup].sort(([a], [b]) => Number(a === "") - Number(b === ""));
  }, [profiles]);
  const grouped = groups.some(([group]) => group !== "");

  return (
    <Select
      value={value == null ? FOLLOW : String(value)}
      onValueChange={(v) => onValueChange(v === FOLLOW ? null : Number(v))}
      disabled={disabled}
    >
      <SelectTrigger id={id} aria-label={ariaLabel} className={cn("w-full min-w-0", className)}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent position="popper">
        <SelectGroup>
          <SelectItem value={FOLLOW}>
            {active
              ? t("Follow task / active: {name}", { name: active.name })
              : t("Follow task / globally active profile")}
          </SelectItem>
        </SelectGroup>
        {groups.map(([group, items]) => (
          <SelectGroup key={group}>
            {grouped && <SelectLabel>{group || t("Other profiles")}</SelectLabel>}
            {items.map((p) => (
              <SelectItem key={p.id} value={String(p.id)}>
                {p.name} ({p.model})
              </SelectItem>
            ))}
          </SelectGroup>
        ))}
      </SelectContent>
    </Select>
  );
}
