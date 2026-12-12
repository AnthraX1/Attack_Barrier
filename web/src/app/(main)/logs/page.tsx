"use client";

import * as React from "react";

import { HTTPLogPanel } from "@/components/http-log-panel";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { fmtRel, fmtTime } from "@/lib/format";
import type { Metrics, Trip } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function LogsPage() {
  const [trips, setTrips] = React.useState<Trip[]>([]);
  const [metrics, setMetrics] = React.useState<Metrics | null>(null);
  const [q, setQ] = React.useState("");
  const [debouncedQ, setDebouncedQ] = React.useState("");
  const [type, setType] = React.useState("");
  const [hostname, setHostname] = React.useState("");
  const [openId, setOpenId] = React.useState<string | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("id");
    if (id) setOpenId(id);
  }, []);

  React.useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQ(q), 250);
    return () => window.clearTimeout(t);
  }, [q]);

  const load = React.useCallback(async () => {
    try {
      const [tr, met] = await Promise.all([
        api.trips({
          q: debouncedQ || undefined,
          type: type || undefined,
          hostname: hostname || undefined,
          has_log: true,
          limit: 500,
        }),
        api.metrics(),
      ]);
      setTrips(tr.trips ?? []);
      setMetrics(met.metrics);
      setError("");
    } catch {
      setError("Could not reach the admin API");
    }
  }, [debouncedQ, type, hostname]);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [load]);

  const open = trips.find((t) => t.id === openId) ?? null;
  React.useEffect(() => {
    if (trips.length === 0) return;
    if (!openId || !trips.some((t) => t.id === openId)) {
      setOpenId(trips[0].id);
    }
  }, [openId, trips]);

  const types = metrics?.by_type ?? [];
  const hosts = metrics?.by_host ?? [];

  return (
    <div>
      <PageHeader
        title="Logs"
        description="Full HTTP request dumps for tripped events, including headers and body."
        action={
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search host, path, IP, body"
            className="w-64"
          />
        }
      />
      {error && <p className="mb-4 text-sm text-destructive">{error}</p>}

      <div className="mb-4 flex flex-wrap gap-2">
        <Button size="sm" variant={type === "" ? "default" : "outline"} onClick={() => setType("")}>
          All types
        </Button>
        {types.map((t) => (
          <Button
            key={t.name}
            size="sm"
            variant={type === t.name ? "default" : "outline"}
            onClick={() => setType(type === t.name ? "" : t.name)}
          >
            {t.name}
            <span className="ml-1 tabular-nums text-[10px] opacity-70">{t.count}</span>
          </Button>
        ))}
      </div>
      {hosts.length > 1 && (
        <div className="mb-4 flex flex-wrap gap-2">
          <Button size="sm" variant={hostname === "" ? "secondary" : "outline"} onClick={() => setHostname("")}>
            All hosts
          </Button>
          {hosts.map((h) => (
            <Button
              key={h.name}
              size="sm"
              variant={hostname === h.name ? "secondary" : "outline"}
              onClick={() => setHostname(hostname === h.name ? "" : h.name)}
            >
              {h.name}
            </Button>
          ))}
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,24rem)_minmax(0,1fr)]">
        <Card>
          <CardContent className="p-0">
            <div className="max-h-[calc(100dvh-16rem)] overflow-auto">
              {trips.map((t) => {
                const active = open?.id === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => {
                      setOpenId(t.id);
                      const url = new URL(window.location.href);
                      url.searchParams.set("id", t.id);
                      window.history.replaceState(null, "", url);
                    }}
                    className={cn(
                      "flex w-full flex-col gap-1 border-b px-4 py-3 text-left transition-colors hover:bg-muted/50",
                      active && "bg-muted",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant="outline" className="font-mono text-[11px]">
                        {t.decoy_type || "trip"}
                      </Badge>
                      <span className="text-[11px] text-muted-foreground" title={fmtTime(t.created_at)}>
                        {fmtRel(t.created_at)}
                      </span>
                    </div>
                    <div className="truncate font-mono text-xs">
                      {[t.method, t.hostname || t.path].filter(Boolean).join(" ")}
                    </div>
                    <div className="truncate font-mono text-[11px] text-muted-foreground">
                      {[t.ip, t.path].filter(Boolean).join(" · ") || "no request line"}
                    </div>
                  </button>
                );
              })}
              {trips.length === 0 && (
                <p className="px-4 py-10 text-center text-sm text-muted-foreground">
                  No HTTP logs yet. Decoy hits and canary reuse capture the full request here.
                </p>
              )}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="flex min-h-[28rem] flex-col pt-4">
            <HTTPLogPanel trip={open} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
