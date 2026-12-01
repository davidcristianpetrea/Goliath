"use client";

import * as React from "react";

import Link from "next/link";

import { Bug, Crosshair, ExternalLink, Pause, Play, Plus, Search, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { BountyWizardSheet } from "@/components/bounty-wizard-sheet";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

function isBountyTask(task: Task): boolean {
  const cat = (task.category_name ?? "").toLowerCase();
  const desc = (task.description ?? "").toLowerCase();
  const name = (task.name ?? "").toLowerCase();
  return cat.startsWith("bug bounty") || desc.startsWith("[bug bounty") || name.includes("bug bounty");
}

function detectTaskPlatform(task: Task): string {
  const txt = `${task.description} ${task.goal} ${task.name ?? ""}`.toLowerCase();
  if (txt.includes("hackerone")) return "HackerOne";
  if (txt.includes("bugcrowd")) return "Bugcrowd";
  if (txt.includes("intigriti")) return "Intigriti";
  if (txt.includes("yeswehack")) return "YesWeHack";
  return "VDP / Private";
}

function statusBadgeVariant(status: Task["status"]): "default" | "secondary" | "destructive" | "outline" {
  switch (status) {
    case "running":
      return "default";
    case "done":
      return "secondary";
    case "failed":
      return "destructive";
    default:
      return "outline";
  }
}

export default function BugBountiesPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [platformFilter, setPlatformFilter] = React.useState("all");
  const [statusFilter, setStatusFilter] = React.useState("all");

  const load = React.useCallback(() => {
    api
      .tasks(null)
      .then((r) => setTasks(r.tasks))
      .catch(() => setTasks([]))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
    const timer = setInterval(load, 8000);
    return () => clearInterval(timer);
  }, [load]);

  const bounties = React.useMemo(() => tasks.filter(isBountyTask), [tasks]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return bounties.filter((b) => {
      if (platformFilter !== "all" && detectTaskPlatform(b) !== platformFilter) return false;
      if (statusFilter === "active" && b.status !== "running") return false;
      if (statusFilter === "paused" && b.status !== "paused" && b.status !== "queued") return false;
      if (statusFilter === "done" && b.status !== "done" && b.status !== "timeout" && b.status !== "failed") return false;
      if (q) {
        const hay = `${b.name ?? ""} ${b.description} ${b.goal}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [bounties, query, platformFilter, statusFilter]);

  const activeCount = bounties.filter((b) => b.status === "running").length;
  const queuedCount = bounties.filter((b) => b.status === "paused" || b.status === "queued").length;
  const doneCount = bounties.filter((b) => b.status === "done" || b.status === "timeout").length;
  const highCritCount = bounties.reduce((acc, b) => acc + (b.findings?.critical ?? 0) + (b.findings?.high ?? 0), 0);

  const toggleControl = async (task: Task) => {
    const action = task.status === "running" ? "pause" : "resume";
    try {
      await api.controlTask(task.id, action);
      toast.success(action === "pause" ? t("Bounty paused") : t("Bounty resumed"));
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <Crosshair className="size-5 text-primary" />
            {t("Bug Bounties")}
          </h1>
          <p className="text-muted-foreground text-sm">
            {t("Paste program pages or scope exports to launch isolated bounty hunts — completely separate from permanent Companies.")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link href="/function/tasks" prefetch={false}>
              {t("All Tasks")}
            </Link>
          </Button>
          <BountyWizardSheet onCreated={() => load()} />
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">{t("Active Hunts")}</CardDescription>
            <CardTitle className="text-2xl tabular-nums">{activeCount}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">{t("Queued / Paused")}</CardDescription>
            <CardTitle className="text-2xl tabular-nums">{queuedCount}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">{t("Completed")}</CardDescription>
            <CardTitle className="text-2xl tabular-nums">{doneCount}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">{t("High + Critical Findings")}</CardDescription>
            <CardTitle className="text-2xl tabular-nums text-primary">{highCritCount}</CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-52 flex-1">
          <Search className="text-muted-foreground pointer-events-none absolute top-2.5 left-2.5 size-4" />
          <Input
            className="pl-8"
            placeholder={t("Search programs, domains, or goals…")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <Select value={platformFilter} onValueChange={setPlatformFilter}>
          <SelectTrigger className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All platforms")}</SelectItem>
            <SelectItem value="HackerOne">HackerOne</SelectItem>
            <SelectItem value="Bugcrowd">Bugcrowd</SelectItem>
            <SelectItem value="Intigriti">Intigriti</SelectItem>
            <SelectItem value="YesWeHack">YesWeHack</SelectItem>
            <SelectItem value="VDP / Private">VDP / Private</SelectItem>
          </SelectContent>
        </Select>
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All statuses")}</SelectItem>
            <SelectItem value="active">{t("Running")}</SelectItem>
            <SelectItem value="paused">{t("Queued / Paused")}</SelectItem>
            <SelectItem value="done">{t("Completed")}</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {/* Bounty Grid */}
      {loading ? (
        <div className="text-muted-foreground py-12 text-center text-sm">{t("Loading bug bounties…")}</div>
      ) : filtered.length === 0 ? (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
            <Crosshair className="size-10 text-muted-foreground/50" />
            <div>
              <p className="font-medium">{t("No bug bounties yet")}</p>
              <p className="text-muted-foreground mt-1 max-w-md text-xs">
                {t("Paste any HackerOne, Bugcrowd, Intigriti, or VDP program page and Goliath will extract scope, out-of-scope blocks, rules, and credentials automatically.")}
              </p>
            </div>
            <BountyWizardSheet
              onCreated={() => load()}
              trigger={
                <Button size="sm">
                  <Plus className="mr-1.5 size-4" />
                  {t("Add Your First Bug Bounty")}
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((b) => {
            const plat = detectTaskPlatform(b);
            const f = b.findings ?? { critical: 0, high: 0, medium: 0, low: 0 };
            const totalFindings = f.critical + f.high + f.medium + f.low;
            return (
              <Card key={b.id} className="flex flex-col justify-between transition-shadow hover:shadow-md">
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="outline" className="text-[11px]">
                        {plat}
                      </Badge>
                      <Badge variant={statusBadgeVariant(b.status)} className="text-[11px] capitalize">
                        {b.status}
                      </Badge>
                    </div>
                    <span className="font-mono text-xs text-muted-foreground">#{b.id}</span>
                  </div>
                  <CardTitle className="mt-2 line-clamp-1 text-base">{b.name || b.description}</CardTitle>
                  <CardDescription className="line-clamp-2 text-xs">{b.goal}</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-muted/40 px-2.5 py-2 text-xs">
                    <div className="flex items-center gap-1.5">
                      <Bug className="size-3.5 text-muted-foreground" />
                      <span className="font-medium">{totalFindings}</span>
                      <span className="text-muted-foreground">{t("findings")}</span>
                    </div>
                    <div className="flex items-center gap-1 font-mono text-[11px]">
                      {f.critical > 0 && <span className="rounded bg-red-500/15 px-1.5 py-0.5 text-red-600 dark:text-red-400">C:{f.critical}</span>}
                      {f.high > 0 && <span className="rounded bg-orange-500/15 px-1.5 py-0.5 text-orange-600 dark:text-orange-400">H:{f.high}</span>}
                      {f.medium > 0 && <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-600 dark:text-amber-400">M:{f.medium}</span>}
                      {f.low > 0 && <span className="rounded bg-slate-500/15 px-1.5 py-0.5 text-muted-foreground">L:{f.low}</span>}
                    </div>
                    {typeof b.goals_total === "number" && b.goals_total > 0 && (
                      <span className={cn("text-[11px]", b.goals_met === b.goals_total ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground")}>
                        {t("Goals {met}/{total}", { met: b.goals_met ?? 0, total: b.goals_total })}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <div className="flex items-center gap-1.5">
                      <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" asChild>
                        <Link href={`/function/tasks/detail?id=${encodeURIComponent(b.id)}`} prefetch={false}>
                          <ExternalLink className="mr-1 size-3" />
                          {t("Open")}
                        </Link>
                      </Button>
                      <Button size="sm" variant="ghost" className="h-7 px-2.5 text-xs" asChild>
                        <Link href="/function/findings" prefetch={false}>
                          <ShieldAlert className="mr-1 size-3" />
                          {t("Findings")}
                        </Link>
                      </Button>
                    </div>
                    {(b.status === "running" || b.status === "paused" || b.status === "queued") && (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => void toggleControl(b)}
                      >
                        {b.status === "running" ? (
                          <>
                            <Pause className="mr-1 size-3" />
                            {t("Pause")}
                          </>
                        ) : (
                          <>
                            <Play className="mr-1 size-3" />
                            {t("Resume")}
                          </>
                        )}
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
