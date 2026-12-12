"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  GlobeIcon,
  NetworkIcon,
  RadioIcon,
  ScrollTextIcon,
  ShieldCheckIcon,
  SirenIcon,
  UsersIcon,
  WaypointsIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { ModeBadge, PolicyBadge } from "@/components/mode-badge";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { fmtRel, shortId } from "@/lib/format";
import type { Group, Metrics, NamedCount, Status, Trip } from "@/lib/types";
import { cn } from "@/lib/utils";

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 animate-pulse rounded-full bg-emerald-400", className)} />;
}

function StatCard({
  label,
  value,
  icon: Icon,
  href,
}: {
  label: string;
  value: number | string;
  icon: React.ElementType;
  href?: string;
}) {
  const inner = (
    <Card className={cn(href && "transition-colors hover:bg-muted/40")}>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-sm font-medium text-muted-foreground">{label}</CardTitle>
        <Icon className="size-3.5 text-muted-foreground" />
      </CardHeader>
      <CardContent>
        <div className="text-2xl font-semibold tabular-nums">{value}</div>
      </CardContent>
    </Card>
  );
  if (!href) return inner;
  return (
    <Link href={href} prefetch={false}>
      {inner}
    </Link>
  );
}

function RankList({ items, empty }: { items: NamedCount[]; empty: string }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (items.length === 0) {
    return <p className="py-8 text-center text-sm text-muted-foreground">{empty}</p>;
  }
  return (
    <div className="space-y-3">
      {items.map((item) => (
        <div key={item.name}>
          <div className="mb-1 flex items-center justify-between gap-3 font-mono text-xs">
            <span className="truncate">{item.name}</span>
            <span className="tabular-nums text-muted-foreground">{item.count}</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
            <div className="h-full rounded-full bg-foreground" style={{ width: `${(item.count / max) * 100}%` }} />
          </div>
        </div>
      ))}
    </div>
  );
}

function fmtHour(bucket: number) {
  return new Date(bucket * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export default function DashboardPage() {
  const [status, setStatus] = React.useState<Status | null>(null);
  const [metrics, setMetrics] = React.useState<Metrics | null>(null);
  const [trips, setTrips] = React.useState<Trip[]>([]);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [st, met, tr] = await Promise.all([
        api.status(),
        api.metrics(),
        api.trips({ has_log: true, limit: 8 }),
      ]);
      setStatus(st);
      setMetrics(met.metrics);
      setTrips(tr.trips ?? []);
      setError("");
    } catch {
      setError("Could not reach the admin API");
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [load]);

  const hourly = React.useMemo(
    () => (metrics?.hourly ?? []).map((p) => ({ ...p, label: fmtHour(p.bucket) })),
    [metrics],
  );

  const groups: Group[] = status?.groups ?? [];
  const tripped = groups.filter((g) => g.trip_reason).length;

  return (
    <div>
      <PageHeader
        title="Dashboard"
        description="Detection metrics from tripwire hits, canary reuse, and captured HTTP logs."
        action={
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <LiveDot />
            polling 5s
          </div>
        }
      />

      {error && <p className="mb-4 text-sm text-destructive">{error}</p>}

      <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Events (24h)" value={metrics?.last_24h ?? 0} icon={ActivityIcon} href="/logs" />
        <StatCard label="Events (7d)" value={metrics?.last_7d ?? 0} icon={RadioIcon} href="/logs" />
        <StatCard label="HTTP logs" value={metrics?.http_logs ?? 0} icon={ScrollTextIcon} href="/logs" />
        <StatCard label="Tripped groups" value={metrics?.tripped_groups ?? tripped} icon={SirenIcon} href="/groups" />
      </div>
      <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Unique IPs" value={metrics?.unique_ips ?? 0} icon={NetworkIcon} href="/clients" />
        <StatCard label="Hosts" value={metrics?.unique_hosts ?? 0} icon={GlobeIcon} href="/sites" />
        <StatCard label="Clients" value={metrics?.counts.clients ?? status?.counts.clients ?? 0} icon={UsersIcon} href="/clients" />
        <StatCard label="Groups" value={metrics?.counts.groups ?? status?.counts.groups ?? 0} icon={WaypointsIcon} href="/groups" />
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ActivityIcon className="size-3.5 text-muted-foreground" />
              Events last 24 hours
            </CardTitle>
          </CardHeader>
          <CardContent>
            {hourly.every((p) => p.count === 0) ? (
              <p className="py-10 text-center text-sm text-muted-foreground">No detection events in the last 24 hours.</p>
            ) : (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={hourly}>
                    <CartesianGrid strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="label" tick={{ fontSize: 10 }} interval={3} />
                    <YAxis allowDecimals={false} width={28} tick={{ fontSize: 11 }} />
                    <Tooltip
                      cursor={{ fill: "var(--muted)" }}
                      contentStyle={{
                        background: "var(--card)",
                        border: "1px solid var(--border)",
                        borderRadius: 8,
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" name="events" fill="var(--foreground)" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-3.5 text-muted-foreground" />
              Policy
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Mode policy</span>
              <PolicyBadge value={status?.policy} />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Default</span>
              <ModeBadge value={status?.default_mode} />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">After trip</span>
              <ModeBadge value={status?.after_trip} />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Trip threshold</span>
              <span className="tabular-nums">{status?.trip_threshold ?? "—"}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Canary trips</span>
              <span className="tabular-nums">{metrics?.canary_trips ?? 0}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Decoy trips</span>
              <span className="tabular-nums">{metrics?.decoy_trips ?? 0}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">LLM</span>
              <Badge variant={status?.llm_enabled ? "default" : "secondary"}>
                {status?.llm_enabled ? "on" : "off"}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">By type</CardTitle>
          </CardHeader>
          <CardContent>
            <RankList items={metrics?.by_type ?? []} empty="No trip types yet." />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">By host</CardTitle>
          </CardHeader>
          <CardContent>
            <RankList items={metrics?.by_host ?? []} empty="No hostnames recorded yet." />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">By IP</CardTitle>
          </CardHeader>
          <CardContent>
            <RankList items={metrics?.by_ip ?? []} empty="No source IPs recorded yet." />
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle className="text-sm">Recent groups</CardTitle>
            <Link href="/groups" prefetch={false} className="text-xs text-muted-foreground hover:text-foreground">
              View all
            </Link>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>Stage</TableHead>
                  <TableHead>Mode</TableHead>
                  <TableHead>Updated</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {groups.slice(0, 8).map((g) => (
                  <TableRow key={g.id}>
                    <TableCell className="font-mono text-xs">{shortId(g.id)}</TableCell>
                    <TableCell className="font-mono text-xs">{g.stage}</TableCell>
                    <TableCell>
                      <ModeBadge value={g.mode} />
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{fmtRel(g.updated_at)}</TableCell>
                  </TableRow>
                ))}
                {groups.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={4} className="py-8 text-center text-muted-foreground">
                      No groups yet
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle className="text-sm">Recent HTTP logs</CardTitle>
            <Link href="/logs" prefetch={false} className="text-xs text-muted-foreground hover:text-foreground">
              View all
            </Link>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Type</TableHead>
                  <TableHead>Host</TableHead>
                  <TableHead>Request</TableHead>
                  <TableHead>When</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {trips.slice(0, 8).map((t) => (
                  <TableRow key={t.id} className="cursor-pointer">
                    <TableCell className="p-0">
                      <Link href={`/logs?id=${encodeURIComponent(t.id)}`} prefetch={false} className="block p-2 font-mono text-xs">
                        {t.decoy_type || "—"}
                      </Link>
                    </TableCell>
                    <TableCell className="max-w-28 truncate p-0 font-mono text-xs">
                      <Link href={`/logs?id=${encodeURIComponent(t.id)}`} prefetch={false} className="block p-2">
                        {t.hostname || "—"}
                      </Link>
                    </TableCell>
                    <TableCell className="max-w-40 truncate p-0 font-mono text-xs">
                      <Link href={`/logs?id=${encodeURIComponent(t.id)}`} prefetch={false} className="block p-2">
                        {[t.method, t.path].filter(Boolean).join(" ") || "—"}
                      </Link>
                    </TableCell>
                    <TableCell className="p-0 text-xs text-muted-foreground">
                      <Link href={`/logs?id=${encodeURIComponent(t.id)}`} prefetch={false} className="block p-2">
                        {fmtRel(t.created_at)}
                      </Link>
                    </TableCell>
                  </TableRow>
                ))}
                {trips.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={4} className="py-8 text-center text-muted-foreground">
                      No HTTP logs yet
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
