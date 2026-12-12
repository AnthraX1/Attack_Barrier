"use client";

import * as React from "react";

import Link from "next/link";

import { HTTPLogPanel } from "@/components/http-log-panel";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { fmtRel, fmtTime, shortId } from "@/lib/format";
import type { Trip } from "@/lib/types";

export default function TripsPage() {
  const [trips, setTrips] = React.useState<Trip[]>([]);
  const [q, setQ] = React.useState("");
  const [openId, setOpenId] = React.useState<string | null>(null);

  React.useEffect(() => {
    const load = () => api.trips({ limit: 500 }).then((r) => setTrips(r.trips ?? [])).catch(() => setTrips([]));
    void load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  const filtered = trips.filter((t) =>
    `${t.method} ${t.hostname} ${t.decoy_type} ${t.path} ${t.url} ${t.ip} ${t.client_id} ${t.group_id}`
      .toLowerCase()
      .includes(q.toLowerCase()),
  );
  const open = filtered.find((t) => t.id === openId) ?? null;

  return (
    <div>
      <PageHeader
        title="Trips"
        description="Tripwire hits: decoy types, canary reuse, and group joins. Full HTTP dumps are on Logs."
        action={<Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter trips" className="w-56" />}
      />
      <Card>
        <CardContent className="pt-4">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Type</TableHead>
                <TableHead>Host</TableHead>
                <TableHead>Request</TableHead>
                <TableHead>IP</TableHead>
                <TableHead>Client</TableHead>
                <TableHead>When</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((t) => (
                <TableRow
                  key={t.id}
                  className="cursor-pointer"
                  data-state={openId === t.id ? "selected" : undefined}
                  onClick={() => setOpenId(openId === t.id ? null : t.id)}
                >
                  <TableCell>
                    <Badge variant="outline" className="font-mono text-[11px]">
                      {t.decoy_type || "—"}
                    </Badge>
                  </TableCell>
                  <TableCell className="max-w-[12rem] truncate font-mono text-xs">{t.hostname || "—"}</TableCell>
                  <TableCell className="max-w-xs truncate font-mono text-xs">
                    {[t.method, t.path || t.url].filter(Boolean).join(" ") || "—"}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{t.ip || "—"}</TableCell>
                  <TableCell className="font-mono text-xs">{shortId(t.client_id)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground" title={fmtTime(t.created_at)}>
                    {fmtRel(t.created_at)}
                  </TableCell>
                </TableRow>
              ))}
              {filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                    No trips yet
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {open && (
        <Card className="mt-4">
          <CardContent className="space-y-3 pt-4">
            <div className="flex justify-end">
              <Link
                href={`/logs?id=${encodeURIComponent(open.id)}`}
                prefetch={false}
                className="text-xs text-muted-foreground hover:text-foreground"
              >
                Open in logs
              </Link>
            </div>
            <HTTPLogPanel trip={open} />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
