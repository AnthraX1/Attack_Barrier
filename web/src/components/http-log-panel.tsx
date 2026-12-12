"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { fmtTime, shortId } from "@/lib/format";
import type { Trip } from "@/lib/types";

export function HTTPLogPanel({ trip }: { trip: Trip | null }) {
  const [copied, setCopied] = React.useState(false);

  async function copyLog() {
    if (!trip?.http_log) return;
    try {
      await navigator.clipboard.writeText(trip.http_log);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  if (!trip) {
    return (
      <div className="flex h-full min-h-64 items-center justify-center rounded-xl border border-dashed p-6 text-sm text-muted-foreground">
        Select an event to inspect the HTTP request, including body.
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-col gap-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className="font-mono text-[11px]">
              {trip.decoy_type || "trip"}
            </Badge>
            <span className="truncate font-mono text-xs">
              {[trip.method, trip.hostname, trip.path || trip.url].filter(Boolean).join(" ") || "HTTP request"}
            </span>
            {trip.body_truncated && (
              <Badge variant="secondary" className="text-[11px]">
                body truncated
              </Badge>
            )}
          </div>
          <p className="font-mono text-[11px] text-muted-foreground">
            {trip.ip || "no ip"} · client {shortId(trip.client_id)} · {fmtTime(trip.created_at)}
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void copyLog()} disabled={!trip.http_log}>
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <pre className="min-h-0 flex-1 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-[11px] leading-5 whitespace-pre-wrap break-all">
        {trip.http_log || "No HTTP log captured for this event."}
      </pre>
    </div>
  );
}
