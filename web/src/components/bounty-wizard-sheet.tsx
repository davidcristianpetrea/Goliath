"use client";

import * as React from "react";

import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Crosshair,
  FileUp,
  Loader2,
  Plus,
  ShieldBan,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  AssetInterceptRuleInput,
  Company,
  ParsedBounty,
  ParsedBountyAsset,
  ParsedBountyCredential,
  Task,
} from "@/lib/types";

const PLATFORMS = ["HackerOne", "Bugcrowd", "Intigriti", "YesWeHack", "VDP / Private"] as const;

const TIMEBOX_OPTIONS = [
  { label: "4h", seconds: 4 * 3600 },
  { label: "12h", seconds: 12 * 3600 },
  { label: "24h", seconds: 24 * 3600 },
  { label: "48h", seconds: 48 * 3600 },
  { label: "No limit", seconds: 0 },
] as const;

function toInterceptBlockRule(asset: ParsedBountyAsset): AssetInterceptRuleInput | null {
  const val = asset.value.trim();
  if (!val) return null;
  if (asset.kind === "wildcard" || val.startsWith("*.")) {
    const clean = val.replace(/^\*\./, ".").toLowerCase();
    return { enabled: true, action: "block", kind: "fuzzy_domain", pattern: clean, note: asset.note || "Out of scope" };
  }
  if (asset.kind === "cidr") {
    return { enabled: true, action: "block", kind: "cidr", pattern: val, note: asset.note || "Out of scope" };
  }
  if (asset.kind === "ip") {
    return { enabled: true, action: "block", kind: "exact_ip", pattern: val, note: asset.note || "Out of scope" };
  }
  if (asset.kind === "url" || val.startsWith("http://") || val.startsWith("https://")) {
    return { enabled: true, action: "block", kind: "fuzzy_url", pattern: val, note: asset.note || "Out of scope" };
  }
  return { enabled: true, action: "block", kind: "exact_domain", pattern: val.toLowerCase(), note: asset.note || "Out of scope" };
}

function toInterceptAllowRules(asset: ParsedBountyAsset): AssetInterceptRuleInput[] {
  const val = asset.value.trim();
  if (!val || asset.kind === "mobile") return [];
  if (asset.kind === "wildcard" || val.startsWith("*.")) {
    const apex = val.replace(/^\*\./, "").toLowerCase();
    return [
      { enabled: true, action: "allow", kind: "fuzzy_domain", pattern: "." + apex, note: asset.note || "In-scope wildcard" },
      { enabled: true, action: "allow", kind: "exact_domain", pattern: apex, note: asset.note || "In-scope apex" },
    ];
  }
  if (asset.kind === "cidr") {
    return [{ enabled: true, action: "allow", kind: "cidr", pattern: val, note: asset.note || "In-scope CIDR" }];
  }
  if (asset.kind === "ip") {
    return [{ enabled: true, action: "allow", kind: "exact_ip", pattern: val, note: asset.note || "In-scope IP" }];
  }
  if (asset.kind === "url" || val.startsWith("http://") || val.startsWith("https://")) {
    return [{ enabled: true, action: "allow", kind: "fuzzy_url", pattern: val, note: asset.note || "In-scope URL" }];
  }
  return [{ enabled: true, action: "allow", kind: "exact_domain", pattern: val.toLowerCase(), note: asset.note || "In-scope domain" }];
}

function toTaskScopePair(asset: ParsedBountyAsset): { kind: string; value: string; reason: string } | null {
  const val = asset.value.trim();
  if (!val) return null;
  const note = asset.note || "In-scope bounty asset";
  if (asset.kind === "wildcard" || val.startsWith("*.")) {
    return { kind: "root_domain", value: val.replace(/^\*\./, ""), reason: note };
  }
  if (asset.kind === "ip" || asset.kind === "cidr") {
    return { kind: asset.kind, value: val, reason: note };
  }
  if (asset.kind === "mobile") {
    return { kind: "keyword", value: val, reason: note };
  }
  let host = val;
  if (val.startsWith("http://") || val.startsWith("https://")) {
    try {
      host = new URL(val).hostname;
    } catch {
      return null;
    }
  }
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) {
    return { kind: "root_domain", value: host, reason: note };
  }
  return { kind: "subdomain", value: host, reason: note };
}

export function BountyWizardSheet({
  onCreated,
  trigger,
}: {
  onCreated: (task: Task) => void;
  trigger?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const [step, setStep] = React.useState<"paste" | "review">("paste");
  const [rawText, setRawText] = React.useState("");
  const [useAI, setUseAI] = React.useState(true);
  const [parsing, setParsing] = React.useState(false);
  const [creating, setCreating] = React.useState(false);

  // Parsed / editable fields
  const [programName, setProgramName] = React.useState("");
  const [platform, setPlatform] = React.useState<string>("HackerOne");
  const [programURL, setProgramURL] = React.useState("");
  const [bountyRange, setBountyRange] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [inScope, setInScope] = React.useState<ParsedBountyAsset[]>([]);
  const [outOfScope, setOutOfScope] = React.useState<ParsedBountyAsset[]>([]);
  const [denyConstraints, setDenyConstraints] = React.useState<string[]>([]);
  const [allowConstraints, setAllowConstraints] = React.useState<string[]>([]);
  const [credentials, setCredentials] = React.useState<ParsedBountyCredential[]>([]);
  const [aiUsed, setAiUsed] = React.useState(false);
  const [aiWarning, setAiWarning] = React.useState("");

  // Inputs for adding chips
  const [newInAsset, setNewInAsset] = React.useState("");
  const [newOutAsset, setNewOutAsset] = React.useState("");
  const [newDeny, setNewDeny] = React.useState("");
  const [newAllow, setNewAllow] = React.useState("");

  // Execution options
  const [timeoutSeconds, setTimeoutSeconds] = React.useState<number>(24 * 3600);
  const [enforceAllowlist, setEnforceAllowlist] = React.useState(true);
  const [targetGate, setTargetGate] = React.useState(false);
  const [startPaused, setStartPaused] = React.useState(false);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [linkedCompanyIds, setLinkedCompanyIds] = React.useState<number[]>([]);

  const fileRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (open) {
      api
        .companies()
        .then(setCompanies)
        .catch(() => setCompanies([]));
    }
  }, [open]);

  const resetAll = () => {
    setStep("paste");
    setRawText("");
    setProgramName("");
    setPlatform("HackerOne");
    setProgramURL("");
    setBountyRange("");
    setDescription("");
    setGoal("");
    setInScope([]);
    setOutOfScope([]);
    setDenyConstraints([]);
    setAllowConstraints([]);
    setCredentials([]);
    setAiUsed(false);
    setAiWarning("");
    setTimeoutSeconds(24 * 3600);
    setEnforceAllowlist(true);
    setTargetGate(false);
    setStartPaused(false);
    setLinkedCompanyIds([]);
  };

  const applyParsed = (p: ParsedBounty) => {
    setProgramName(p.program_name || "");
    setPlatform(PLATFORMS.includes(p.platform as (typeof PLATFORMS)[number]) ? p.platform : "VDP / Private");
    setProgramURL(p.program_url || "");
    setBountyRange(p.bounty_range || "");
    setDescription(p.description || "");
    setGoal(p.goal || "");
    setInScope(p.in_scope || []);
    setOutOfScope(p.out_of_scope || []);
    setDenyConstraints(p.deny_constraints || []);
    setAllowConstraints(p.allow_constraints || []);
    setCredentials(p.credentials || []);
    setAiUsed(p.ai_used);
    setAiWarning(p.ai_warning || "");
    setStep("review");
  };

  const handleFileUpload = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const file = files[0];
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setRawText(reader.result);
        toast.success(t("Loaded {name}", { name: file.name }));
      }
    };
    reader.readAsText(file);
    if (fileRef.current) fileRef.current.value = "";
  };

  const runExtract = async () => {
    if (!rawText.trim()) {
      toast.error(t("Paste a bug bounty program page, HackerOne CSV, or Burp JSON scope first"));
      return;
    }
    setParsing(true);
    try {
      const parsed = await api.parseBounty({ raw_text: rawText, format: "auto", use_ai: useAI });
      applyParsed(parsed);
    } catch (e) {
      toast.error(t("Extraction failed: {error}", { error: (e as Error).message }));
    } finally {
      setParsing(false);
    }
  };

  const launchBounty = async () => {
    if (!programName.trim() || !goal.trim()) {
      toast.error(t("Program name and testing goal are required"));
      return;
    }
    setCreating(true);
    try {
      // Ensure "Bug Bounty" category exists so bounties stay cleanly grouped & separate from Companies.
      const cats = await api.taskCategories().catch(() => []);
      let bountyCat = cats.find((c) => c.name.toLowerCase() === "bug bounty");
      if (!bountyCat) {
        bountyCat = await api.createTaskCategory("Bug Bounty");
      }

      const descPrefix = `[Bug Bounty · ${platform}]`;
      const finalDesc = description.trim().startsWith("[Bug Bounty")
        ? description.trim()
        : `${descPrefix} ${description.trim() || programName.trim()}${bountyRange ? ` · Rewards: ${bountyRange}` : ""}${programURL ? ` (${programURL})` : ""}`;

      const blockRules = outOfScope
        .map(toInterceptBlockRule)
        .filter((r): r is AssetInterceptRuleInput => r !== null);
      const allowRules = enforceAllowlist ? inScope.flatMap(toInterceptAllowRules) : [];
      const interceptRules = [...blockRules, ...allowRules];

      const created = await api.createTask({
        name: programName.trim(),
        categoryId: bountyCat.id,
        description: finalDesc,
        goal: goal.trim(),
        companyIds: linkedCompanyIds,
        timeoutSeconds,
        targetGate,
        interceptRules,
        credentials: credentials
          .map((c) => ({ domain: c.domain.trim(), username: c.username.trim(), password: c.password, note: c.note ?? "" }))
          .filter((c) => c.domain !== "" && c.username !== ""),
      });

      // Add in-scope assets & policy constraints in parallel (best-effort per item so partial warnings never lose the task).
      const scopeCalls = inScope
        .map(toTaskScopePair)
        .filter((s): s is { kind: string; value: string; reason: string } => s !== null)
        .map((s) => api.addTaskScope(created.id, s.kind, s.value, s.reason).catch(() => null));
      const denyCalls = denyConstraints
        .map((c) => c.trim())
        .filter(Boolean)
        .map((c) => api.addConstraint(created.id, c, "deny").catch(() => null));
      const allowCalls = allowConstraints
        .map((c) => c.trim())
        .filter(Boolean)
        .map((c) => api.addConstraint(created.id, c, "allow").catch(() => null));

      await Promise.all([...scopeCalls, ...denyCalls, ...allowCalls]);

      if (startPaused) {
        await api.controlTask(created.id, "pause").catch(() => null);
      }

      toast.success(
        startPaused
          ? t("Bug bounty created and paused in queue")
          : t("Bug bounty launched and exploring!"),
      );
      resetAll();
      setOpen(false);
      onCreated(created);
    } catch (e) {
      toast.error(t("Launch failed: {error}", { error: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  };

  return (
    <Sheet
      open={open}
      onOpenChange={(v) => {
        setOpen(v);
        if (!v) resetAll();
      }}
    >
      <SheetTrigger asChild>
        {trigger ?? (
          <Button size="sm">
            <Plus className="mr-1.5 size-4" />
            {t("Add Bug Bounty")}
          </Button>
        )}
      </SheetTrigger>
      <SheetContent side="right" className="w-full! max-w-none! gap-0 p-0 sm:w-[52vw]! sm:max-w-[52vw]!">
        <SheetHeader className="border-b p-5 sm:p-6">
          <div className="flex items-center gap-2">
            <Crosshair className="size-5 text-primary" />
            <SheetTitle>{t("Quick Add Bug Bounty")}</SheetTitle>
          </div>
          <SheetDescription>
            {step === "paste"
              ? t("Paste any HackerOne, Bugcrowd, Intigriti, YesWeHack, or VDP page — or import H1 CSV / Burp JSON. Runs independently of Companies.")
              : t("Review extracted scope, out-of-scope hard blocks, policy constraints, and credentials before launching.")}
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-5 sm:p-6">
          {step === "paste" ? (
            <div className="flex flex-col gap-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 p-3 text-xs">
                <div className="flex items-center gap-2 text-muted-foreground">
                  <Sparkles className="size-4 shrink-0 text-primary" />
                  <span>{t("AI-assisted extraction")}</span>
                </div>
                <div className="flex items-center gap-3">
                  <Switch checked={useAI} onCheckedChange={setUseAI} aria-label={t("AI-assisted extraction")} />
                  <input
                    ref={fileRef}
                    type="file"
                    accept=".csv,.json,.txt,.md"
                    className="hidden"
                    onChange={(e) => handleFileUpload(e.target.files)}
                  />
                  <Button type="button" variant="outline" size="sm" className="h-7 text-xs" onClick={() => fileRef.current?.click()}>
                    <FileUp className="mr-1.5 size-3.5" />
                    {t("Import CSV / Burp JSON")}
                  </Button>
                </div>
              </div>

              <div className="grid gap-2">
                <Label htmlFor="bounty-raw-text">{t("Program brief, scope table, or export")}</Label>
                <Textarea
                  id="bounty-raw-text"
                  className="min-h-72 font-mono text-xs leading-relaxed"
                  placeholder={t(
                    "Paste the full program text (overview, in-scope assets, scope exclusions, rewards, staging credentials) or drop a HackerOne CSV / Burp JSON...",
                  )}
                  value={rawText}
                  onChange={(e) => setRawText(e.target.value)}
                />
              </div>

              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => setStep("review")}
                  className="text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
                >
                  {t("Skip to manual setup")}
                </button>
                <Button type="button" onClick={runExtract} disabled={parsing || !rawText.trim()}>
                  {parsing ? <Loader2 className="mr-1.5 size-4 animate-spin" /> : <Sparkles className="mr-1.5 size-4" />}
                  {parsing ? t("Extracting scope & rules…") : t("Extract & Build Bounty")}
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-col gap-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Button type="button" variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={() => setStep("paste")}>
                  <ArrowLeft className="mr-1 size-3.5" />
                  {t("Back to paste")}
                </Button>
                {aiUsed ? (
                  <Badge variant="secondary" className="gap-1 text-xs">
                    <CheckCircle2 className="size-3 text-emerald-500" />
                    {t("Extracted with AI")}
                  </Badge>
                ) : aiWarning ? (
                  <Badge variant="outline" className="gap-1 border-amber-500/40 text-xs text-amber-600 dark:text-amber-400">
                    <AlertTriangle className="size-3" />
                    {t("Deterministic parser used")}
                  </Badge>
                ) : null}
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label>{t("Program name")}</Label>
                  <Input value={programName} onChange={(e) => setProgramName(e.target.value)} placeholder="e.g. Bumble & Badoo" />
                </div>
                <div className="grid gap-1.5">
                  <Label>{t("Platform")}</Label>
                  <Select value={platform} onValueChange={setPlatform}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PLATFORMS.map((p) => (
                        <SelectItem key={p} value={p}>
                          {p}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-1.5">
                  <Label>{t("Program URL (optional)")}</Label>
                  <Input value={programURL} onChange={(e) => setProgramURL(e.target.value)} placeholder="https://hackerone.com/..." />
                </div>
                <div className="grid gap-1.5">
                  <Label>{t("Reward range (optional)")}</Label>
                  <Input value={bountyRange} onChange={(e) => setBountyRange(e.target.value)} placeholder="$50 – $6,000" />
                </div>
              </div>

              <div className="grid gap-1.5">
                <Label>{t("Mission goal")}</Label>
                <Textarea className="min-h-24 text-sm" value={goal} onChange={(e) => setGoal(e.target.value)} />
              </div>

              <div className="grid gap-1.5">
                <Label>{t("Program summary")}</Label>
                <Textarea className="min-h-16 text-sm" value={description} onChange={(e) => setDescription(e.target.value)} />
              </div>

              {/* In-Scope Assets */}
              <div className="flex flex-col gap-2 rounded-lg border p-3">
                <div className="flex items-center justify-between">
                  <Label className="text-xs font-semibold uppercase tracking-wide text-emerald-600 dark:text-emerald-400">
                    {t("In-Scope Assets ({count})", { count: inScope.length })}
                  </Label>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {inScope.map((a, idx) => (
                    <Badge key={`${a.value}-${idx}`} variant="secondary" className="gap-1.5 pr-1 font-mono text-xs">
                      <span className="text-[10px] uppercase opacity-60">{a.kind}</span>
                      <span>{a.value}</span>
                      <button
                        type="button"
                        aria-label={t("Remove")}
                        onClick={() => setInScope((prev) => prev.filter((_, i) => i !== idx))}
                        className="rounded p-0.5 hover:bg-muted"
                      >
                        <X className="size-3" />
                      </button>
                    </Badge>
                  ))}
                </div>
                <div className="flex gap-2">
                  <Input
                    className="h-8 font-mono text-xs"
                    placeholder={t("Add domain, *.wildcard, IP, or app ID…")}
                    value={newInAsset}
                    onChange={(e) => setNewInAsset(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && newInAsset.trim()) {
                        e.preventDefault();
                        const v = newInAsset.trim();
                        const kind = v.startsWith("*.") ? "wildcard" : v.startsWith("http") ? "url" : "domain";
                        setInScope((prev) => [...prev, { value: v, kind }]);
                        setNewInAsset("");
                      }
                    }}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8"
                    onClick={() => {
                      if (!newInAsset.trim()) return;
                      const v = newInAsset.trim();
                      const kind = v.startsWith("*.") ? "wildcard" : v.startsWith("http") ? "url" : "domain";
                      setInScope((prev) => [...prev, { value: v, kind }]);
                      setNewInAsset("");
                    }}
                  >
                    {t("Add")}
                  </Button>
                </div>
              </div>

              {/* Out-of-Scope Hard Blocks */}
              <div className="flex flex-col gap-2 rounded-lg border border-destructive/30 bg-destructive/5 p-3">
                <div className="flex items-center gap-1.5">
                  <ShieldBan className="size-3.5 text-destructive" />
                  <Label className="text-xs font-semibold uppercase tracking-wide text-destructive">
                    {t("Out-of-Scope Hard Blocks ({count})", { count: outOfScope.length })}
                  </Label>
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {t("Automatically enforced as task-level block rules so workers never touch excluded hosts.")}
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {outOfScope.map((a, idx) => (
                    <Badge key={`${a.value}-${idx}`} variant="destructive" className="gap-1.5 pr-1 font-mono text-xs">
                      <span>{a.value}</span>
                      <button
                        type="button"
                        aria-label={t("Remove")}
                        onClick={() => setOutOfScope((prev) => prev.filter((_, i) => i !== idx))}
                        className="rounded p-0.5 hover:bg-black/20"
                      >
                        <X className="size-3" />
                      </button>
                    </Badge>
                  ))}
                </div>
                <div className="flex gap-2">
                  <Input
                    className="h-8 bg-background font-mono text-xs"
                    placeholder={t("Add excluded domain or *.wildcard…")}
                    value={newOutAsset}
                    onChange={(e) => setNewOutAsset(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && newOutAsset.trim()) {
                        e.preventDefault();
                        const v = newOutAsset.trim();
                        const kind = v.startsWith("*.") ? "wildcard" : v.startsWith("http") ? "url" : "domain";
                        setOutOfScope((prev) => [...prev, { value: v, kind }]);
                        setNewOutAsset("");
                      }
                    }}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8"
                    onClick={() => {
                      if (!newOutAsset.trim()) return;
                      const v = newOutAsset.trim();
                      const kind = v.startsWith("*.") ? "wildcard" : v.startsWith("http") ? "url" : "domain";
                      setOutOfScope((prev) => [...prev, { value: v, kind }]);
                      setNewOutAsset("");
                    }}
                  >
                    {t("Add")}
                  </Button>
                </div>
              </div>

              {/* Policy Constraints */}
              <div className="flex flex-col gap-2 rounded-lg border p-3">
                <Label className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  {t("Policy Rules & Exclusions")}
                </Label>
                <div className="flex flex-col gap-1.5">
                  {denyConstraints.map((c, idx) => (
                    <div key={`d-${idx}`} className="flex items-center justify-between gap-2 rounded bg-destructive/10 px-2.5 py-1 text-xs">
                      <span className="truncate">
                        <strong className="mr-1 text-destructive">DENY:</strong>
                        {c}
                      </span>
                      <button type="button" onClick={() => setDenyConstraints((p) => p.filter((_, i) => i !== idx))}>
                        <X className="size-3.5 text-muted-foreground hover:text-foreground" />
                      </button>
                    </div>
                  ))}
                  {allowConstraints.map((c, idx) => (
                    <div key={`a-${idx}`} className="flex items-center justify-between gap-2 rounded bg-emerald-500/10 px-2.5 py-1 text-xs">
                      <span className="truncate">
                        <strong className="mr-1 text-emerald-600 dark:text-emerald-400">ALLOW:</strong>
                        {c}
                      </span>
                      <button type="button" onClick={() => setAllowConstraints((p) => p.filter((_, i) => i !== idx))}>
                        <X className="size-3.5 text-muted-foreground hover:text-foreground" />
                      </button>
                    </div>
                  ))}
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="flex gap-1.5">
                    <Input
                      className="h-8 text-xs"
                      placeholder={t("Add DENY rule (e.g. No DoS)")}
                      value={newDeny}
                      onChange={(e) => setNewDeny(e.target.value)}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 px-2 text-xs"
                      onClick={() => {
                        if (newDeny.trim()) {
                          setDenyConstraints((p) => [...p, newDeny.trim()]);
                          setNewDeny("");
                        }
                      }}
                    >
                      +
                    </Button>
                  </div>
                  <div className="flex gap-1.5">
                    <Input
                      className="h-8 text-xs"
                      placeholder={t("Add ALLOW rule (e.g. X-BugBounty header)")}
                      value={newAllow}
                      onChange={(e) => setNewAllow(e.target.value)}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 px-2 text-xs"
                      onClick={() => {
                        if (newAllow.trim()) {
                          setAllowConstraints((p) => [...p, newAllow.trim()]);
                          setNewAllow("");
                        }
                      }}
                    >
                      +
                    </Button>
                  </div>
                </div>
              </div>

              {/* Test / Staging Credentials */}
              <div className="flex flex-col gap-2 rounded-lg border p-3">
                <div className="flex items-center justify-between">
                  <Label className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    {t("Test / Staging Credentials ({count})", { count: credentials.length })}
                  </Label>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 text-xs"
                    onClick={() => setCredentials((prev) => [...prev, { domain: "", username: "", password: "", note: "" }])}
                  >
                    <Plus className="mr-1 size-3" />
                    {t("Add account")}
                  </Button>
                </div>
                {credentials.map((c, idx) => (
                  <div key={idx} className="grid gap-1.5 sm:grid-cols-[1fr_1fr_1fr_auto]">
                    <Input
                      className="h-8 text-xs"
                      placeholder={t("domain")}
                      value={c.domain}
                      onChange={(e) => setCredentials((p) => p.map((x, i) => (i === idx ? { ...x, domain: e.target.value } : x)))}
                    />
                    <Input
                      className="h-8 text-xs"
                      placeholder={t("username / phone")}
                      value={c.username}
                      onChange={(e) => setCredentials((p) => p.map((x, i) => (i === idx ? { ...x, username: e.target.value } : x)))}
                    />
                    <Input
                      className="h-8 text-xs"
                      placeholder={t("password / OTP")}
                      value={c.password}
                      onChange={(e) => setCredentials((p) => p.map((x, i) => (i === idx ? { ...x, password: e.target.value } : x)))}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="size-8"
                      onClick={() => setCredentials((p) => p.filter((_, i) => i !== idx))}
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  </div>
                ))}
              </div>

              {/* Execution & Safety Controls */}
              <div className="flex flex-col gap-3 rounded-lg border p-3">
                <Label className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  {t("Execution & Safety")}
                </Label>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-xs text-muted-foreground">{t("Timebox:")}</span>
                  {TIMEBOX_OPTIONS.map((opt) => (
                    <Button
                      key={opt.label}
                      type="button"
                      size="sm"
                      variant={timeoutSeconds === opt.seconds ? "default" : "outline"}
                      className="h-7 px-2.5 text-xs"
                      onClick={() => setTimeoutSeconds(opt.seconds)}
                    >
                      {t(opt.label)}
                    </Button>
                  ))}
                </div>
                <label className="flex items-center gap-2 text-xs">
                  <Checkbox checked={enforceAllowlist} onCheckedChange={(v) => setEnforceAllowlist(!!v)} />
                  <span>{t("Enforce strict in-scope allowlist (block all unlisted domains)")}</span>
                </label>
                <label className="flex items-center gap-2 text-xs">
                  <Checkbox checked={targetGate} onCheckedChange={(v) => setTargetGate(!!v)} />
                  <span>{t("Strict target approval gate (require approval for unpinned hosts)")}</span>
                </label>
                <label className="flex items-center gap-2 text-xs">
                  <Checkbox checked={startPaused} onCheckedChange={(v) => setStartPaused(!!v)} />
                  <span>{t("Start paused (queue this bounty without starting immediately)")}</span>
                </label>
                {companies.length > 0 && (
                  <Collapsible>
                    <CollapsibleTrigger className="text-xs text-muted-foreground hover:text-foreground">
                      {t("Optional: link to a Company (keep empty for standalone bounties)")}
                    </CollapsibleTrigger>
                    <CollapsibleContent className="flex flex-wrap gap-2 pt-2">
                      {companies.map((c) => {
                        const checked = linkedCompanyIds.includes(c.id);
                        return (
                          <label key={c.id} className="flex items-center gap-1.5 rounded border px-2 py-1 text-xs">
                            <Checkbox
                              checked={checked}
                              onCheckedChange={(v) =>
                                setLinkedCompanyIds((prev) => (v ? [...prev, c.id] : prev.filter((id) => id !== c.id)))
                              }
                            />
                            {c.name}
                          </label>
                        );
                      })}
                    </CollapsibleContent>
                  </Collapsible>
                )}
              </div>
            </div>
          )}
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button type="button" variant="outline" onClick={() => setOpen(false)}>
            {t("Cancel")}
          </Button>
          {step === "review" && (
            <Button type="button" onClick={launchBounty} disabled={creating}>
              {creating && <Loader2 className="mr-1.5 size-4 animate-spin" />}
              {startPaused ? t("Queue Bounty") : t("Launch Bounty")}
            </Button>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
