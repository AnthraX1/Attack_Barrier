"use client";

import * as React from "react";

import { ModeBadge, StageBadge } from "@/components/mode-badge";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { fmtRel, fmtTime, shortId } from "@/lib/format";
import type { Group } from "@/lib/types";

export default function GroupsPage() {
  const [groups, setGroups] = React.useState<Group[]>([]);
  const [q, setQ] = React.useState("");

  React.useEffect(() => {
    api.groups().then((r) => setGroups(r.groups ?? [])).catch(() => setGroups([]));
  }, []);

  const filtered = groups.filter((g) => {
    const hay = `${g.id} ${g.token} ${g.stage} ${g.mode} ${g.trip_reason} ${(g.ips ?? []).join(" ")}`.toLowerCase();
    return hay.includes(q.toLowerCase());
  });

  return (
    <div>
      <PageHeader
        title="Groups"
        description="Identity groups share an HMAC token across rotating IPs. Stage and mode are per-group."
        action={<Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter groups" className="w-56" />}
      />
      <Card>
        <CardContent className="pt-4">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Group</TableHead>
                <TableHead>Stage</TableHead>
                <TableHead>Mode</TableHead>
                <TableHead>Trip reason</TableHead>
                <TableHead>IPs</TableHead>
                <TableHead>Updated</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((g) => (
                <TableRow key={g.id}>
                  <TableCell>
                    <div className="font-mono text-xs">{shortId(g.id, 12)}</div>
                    {g.token && <div className="font-mono text-[10px] text-muted-foreground">{shortId(g.token, 16)}</div>}
                  </TableCell>
                  <TableCell>
                    <StageBadge value={g.stage} />
                  </TableCell>
                  <TableCell>
                    <ModeBadge value={g.mode} />
                  </TableCell>
                  <TableCell className="max-w-48 truncate text-xs">{g.trip_reason || "—"}</TableCell>
                  <TableCell>
                    <div className="flex max-w-56 flex-wrap gap-1">
                      {(g.ips ?? []).slice(0, 4).map((ip) => (
                        <Badge key={ip} variant="outline" className="font-mono text-[10px]">
                          {ip}
                        </Badge>
                      ))}
                      {(g.ips?.length ?? 0) > 4 && (
                        <Badge variant="secondary" className="text-[10px]">
                          +{(g.ips?.length ?? 0) - 4}
                        </Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground" title={fmtTime(g.updated_at)}>
                    {fmtRel(g.updated_at)}
                  </TableCell>
                </TableRow>
              ))}
              {filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                    No groups yet
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
