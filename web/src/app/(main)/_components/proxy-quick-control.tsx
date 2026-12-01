"use client";

import { useCallback, useEffect, useState } from "react";

import Link from "next/link";

import { CheckCircle2, Globe, Loader2, Plus, Shield, Trash2, Wifi } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ProxyProfilesResponse, ProxyTestResult } from "@/lib/types";
import { cn } from "@/lib/utils";

export const PROXY_UPDATED_EVENT = "goliath:proxy-updated";

export function notifyProxyUpdated() {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(PROXY_UPDATED_EVENT));
  }
}

export function ProxyQuickControl() {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<ProxyProfilesResponse | null>(null);
  const [toggling, setToggling] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<ProxyTestResult | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [notes, setNotes] = useState("");
  const [syncWS, setSyncWS] = useState(false);
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    api
      .proxyProfiles()
      .then(setData)
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    load();
    const onUpdated = () => load();
    window.addEventListener(PROXY_UPDATED_EVENT, onUpdated);
    return () => window.removeEventListener(PROXY_UPDATED_EVENT, onUpdated);
  }, [load]);

  const toggleEnabled = (v: boolean) => {
    setToggling(true);
    api
      .setSettings({ global_proxy_enabled: v })
      .then(() => {
        load();
        notifyProxyUpdated();
        toast.success(v ? t("Global proxy enabled") : t("Global proxy paused (credentials kept)"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setToggling(false));
  };

  const runTest = (profileId?: string) => {
    setTesting(true);
    setTestResult(null);
    const mode = data?.enabled ? "active" : "direct";
    api
      .testProxy(profileId ? { profile_id: profileId } : { mode })
      .then((res) => {
        setTestResult(res);
        if (!res.ok) {
          toast.error(t("Proxy test failed: {error}", { error: res.error || t("unknown error") }));
        }
      })
      .catch((e) => toast.error(t("Proxy test failed: {error}", { error: (e as Error).message })))
      .finally(() => setTesting(false));
  };

  const activate = (id: string) => {
    api
      .activateProxyProfile(id, { sync_web_search: syncWS })
      .then((res) => {
        setData(res);
        setTestResult(null);
        notifyProxyUpdated();
        toast.success(t("Proxy profile activated"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })));
  };

  const remove = (id: string) => {
    api
      .deleteProxyProfile(id)
      .then((res) => {
        setData(res);
        toast.success(t("Proxy profile deleted"));
      })
      .catch((e) => toast.error(t("Delete failed: {error}", { error: (e as Error).message })));
  };

  const saveNew = () => {
    if (!name.trim() || !url.trim()) {
      toast.error(t("Please enter a profile name and proxy URL"));
      return;
    }
    setSaving(true);
    api
      .saveProxyProfile({
        name: name.trim(),
        url: url.trim(),
        notes: notes.trim(),
        activate: true,
        sync_web_search: syncWS,
      })
      .then((res) => {
        setData(res);
        setName("");
        setUrl("");
        setNotes("");
        setShowAdd(false);
        setTestResult(null);
        notifyProxyUpdated();
        toast.success(t("Proxy profile saved and activated"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const enabled = data?.enabled ?? false;
  const proxySet = data?.proxy_set ?? false;
  const hint = data?.active_hint ?? "";
  const shortHost = hint.replace(/^[a-z0-9]+:\/\//i, "");

  return (
    <Popover
      open={open}
      onOpenChange={(v) => {
        setOpen(v);
        if (v) load();
      }}
    >
      <PopoverTrigger asChild>
        <Button
          variant="outline"
          size="sm"
          className="h-8 gap-1.5 px-2.5 text-xs font-medium"
          title={hint ? `${enabled ? t("Proxy active") : t("Proxy paused")}: ${hint}` : t("Direct egress (no global proxy)")}
        >
          <span
            className={cn(
              "size-2 shrink-0 rounded-full",
              enabled ? "bg-emerald-500" : proxySet ? "bg-amber-500" : "bg-muted-foreground/40",
            )}
          />
          <Shield className="size-3.5 shrink-0" />
          <span className="hidden max-w-28 truncate sm:inline">
            {enabled ? shortHost || t("VPN / Proxy") : proxySet ? t("Proxy paused") : t("Direct")}
          </span>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-88 max-w-[calc(100vw-1rem)] p-4">
        <div className="flex flex-col gap-3.5">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-sm font-medium leading-none">{t("Egress Proxy & VPN")}</p>
              <p className="mt-1 truncate font-mono text-xs text-muted-foreground">
                {hint ? hint : t("Direct connection (no proxy set)")}
              </p>
            </div>
            {proxySet && (
              <Switch
                checked={enabled}
                disabled={toggling}
                aria-label={t("Enable global proxy")}
                onCheckedChange={toggleEnabled}
              />
            )}
          </div>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="flex-1 text-xs"
              disabled={testing}
              onClick={() => runTest()}
            >
              {testing ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Wifi className="mr-1.5 size-3.5" />}
              {testing ? t("Checking IP…") : t("Check Exit IP")}
            </Button>
            <Button
              type="button"
              variant={showAdd ? "secondary" : "outline"}
              size="sm"
              className="text-xs"
              onClick={() => setShowAdd((v) => !v)}
            >
              <Plus className="mr-1 size-3.5" />
              {t("Add")}
            </Button>
          </div>

          {testResult && (
            <div
              className={cn(
                "rounded-md border px-2.5 py-2 text-xs",
                testResult.ok
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-destructive/30 bg-destructive/10 text-destructive",
              )}
            >
              {testResult.ok ? (
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-mono font-medium">
                    <CheckCircle2 className="size-3.5 shrink-0" />
                    {testResult.ip}
                  </span>
                  <span className="text-[11px] opacity-80">
                    {testResult.via_proxy ? t("Via proxy") : t("Direct")} · {testResult.latency_ms}ms
                  </span>
                </div>
              ) : (
                <p className="break-words">{testResult.error}</p>
              )}
            </div>
          )}

          {showAdd && (
            <div className="flex flex-col gap-2 rounded-md border bg-muted/30 p-2.5">
              <Input
                placeholder={t("Profile name (e.g. Mullvad NL)")}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="h-8 text-xs"
              />
              <Input
                placeholder={t("socks5://user:pass@host:1080 or http://...")}
                value={url}
                autoComplete="off"
                onChange={(e) => setUrl(e.target.value)}
                className="h-8 font-mono text-xs"
              />
              <Input
                placeholder={t("Notes (optional)")}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                className="h-8 text-xs"
              />
              <label className="flex items-center gap-2 text-xs text-muted-foreground">
                <Checkbox checked={syncWS} onCheckedChange={(v) => setSyncWS(!!v)} />
                {t("Also use for web search")}
              </label>
              <Button type="button" size="sm" className="h-8 text-xs" disabled={saving} onClick={saveNew}>
                {saving && <Loader2 className="mr-1.5 size-3.5 animate-spin" />}
                {t("Save & Activate")}
              </Button>
            </div>
          )}

          {data && data.profiles.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <Label className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                {t("Saved Profiles")}
              </Label>
              <div className="flex max-h-44 flex-col gap-1.5 overflow-y-auto pr-0.5">
                {data.profiles.map((p) => (
                  <div
                    key={p.id}
                    className={cn(
                      "flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-xs",
                      p.active && enabled && "border-primary/40 bg-primary/5",
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-medium">{p.name}</span>
                        {p.active && (
                          <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                            {enabled ? t("Active") : t("Selected")}
                          </Badge>
                        )}
                      </div>
                      <p className="truncate font-mono text-[11px] text-muted-foreground">{p.host_hint}</p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {!p.active && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 text-[11px]"
                          onClick={() => activate(p.id)}
                        >
                          {t("Use")}
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        title={t("Check Exit IP")}
                        disabled={testing}
                        onClick={() => runTest(p.id)}
                      >
                        <Globe className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-7 text-muted-foreground hover:text-destructive"
                        title={t("Delete")}
                        onClick={() => remove(p.id)}
                      >
                        <Trash2 className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="flex items-center justify-between border-t pt-2.5 text-[11px] text-muted-foreground">
            <span>
              {t("MITM Capture")}: {data?.traffic_capture ? t("On") : t("Off")}
            </span>
            <Link
              href="/system/settings"
              prefetch={false}
              onClick={() => setOpen(false)}
              className="font-medium text-primary hover:underline"
            >
              {t("Full Proxy Settings →")}
            </Link>
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}
