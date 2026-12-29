"use client";

import * as React from "react";

import { toast } from "sonner";

import { LLMBackendSelect } from "@/components/llm-backend-select";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { healthOf } from "@/lib/llm-accounts";
import type { Agent, LLMPoolMember, LLMProfile } from "@/lib/types";

// The built-in roles in the order a task runs through them; other agents follow.
const ROLE_ORDER = ["goals", "planner", "worker", "mainagent"];
const rank = (key: string) => (ROLE_ORDER.includes(key) ? ROLE_ORDER.indexOf(key) : ROLE_ORDER.length);

// "Which backend does each role use", all roles at a glance. It writes the same agent binding
// (llm_profile_id) as the picker in the agent editor.
export function RoleBackendsCard({ agents, onChanged }: { agents: Agent[]; onChanged: () => void }) {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [members, setMembers] = React.useState<Map<string, LLMPoolMember>>(new Map());
  const [saving, setSaving] = React.useState<string | null>(null);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => {});
    api
      .llmPool()
      .then((s) => setMembers(new Map((s.chain ?? []).map((m) => [m.profile_id, m]))))
      .catch(() => {});
  }, []);

  if (profiles.length === 0 || agents.length === 0) return null;
  const active = profiles.find((p) => p.is_default);
  const rows = [...agents].sort((a, b) => rank(a.key) - rank(b.key));

  async function bind(agent: Agent, profileId: number | null) {
    setSaving(agent.key);
    try {
      await api.saveAgentConfig(agent.key, { llm_profile_id: profileId });
      const name = profiles.find((p) => Number(p.id) === profileId)?.name;
      toast.success(
        name
          ? t("{role} now uses {name}", { role: agent.name, name })
          : t("{role} now follows the task / active profile", { role: agent.name }),
      );
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(null);
      onChanged();
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Backend per role")}</CardTitle>
        <CardDescription>
          {t(
            "Pick the LLM account each role runs on; changes save immediately. A role with its own account ignores the task's profile chain, worker rotation and the active profile.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="divide-y rounded-lg border">
          {rows.map((a) => {
            const bound = profiles.find((p) => Number(p.id) === a.llm_profile_id);
            const effective = bound ?? active;
            const health = effective && healthOf(effective, members.get(effective.id));
            return (
              <li key={a.key} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2">
                <div className="min-w-40 flex-1">
                  <span className="font-medium text-sm">{a.name}</span>{" "}
                  <span className="font-mono text-muted-foreground text-xs">{a.key}</span>
                </div>
                <LLMBackendSelect
                  aria-label={t("Backend for {role}", { role: a.name })}
                  className="w-full sm:w-80"
                  value={a.llm_profile_id ?? null}
                  profiles={profiles}
                  disabled={saving !== null}
                  onValueChange={(id) => void bind(a, id)}
                />
                <div className="sm:w-36">
                  {health && (
                    <Badge variant="outline" className={health.cls} title={health.hint}>
                      {health.label}
                    </Badge>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}
