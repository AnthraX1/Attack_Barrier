"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { StageBadge } from "@/components/mode-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { Sinklet, Site } from "@/lib/types";

export default function SinkletsPage() {
  const [packs, setPacks] = React.useState<Sinklet[]>([]);
  const [sites, setSites] = React.useState<Site[]>([]);

  React.useEffect(() => {
    Promise.all([api.sinklets(), api.sites()])
      .then(([p, s]) => {
        setPacks(p.sinklets ?? []);
        setSites(s.sites ?? []);
      })
      .catch(() => {
        setPacks([]);
        setSites([]);
      });
  }, []);

  function usedBy(id: string): string[] {
    return sites.filter((s) => (s.sinklet_ids ?? []).includes(id)).map((s) => s.hostname);
  }

  return (
    <div>
      <PageHeader
        title="Sinklets"
        description="YAML packs stay on disk. Enablement is per site in the database — toggle them on the Sites page."
      />
      <Card>
        <CardContent className="pt-4">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>ID</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Stage</TableHead>
                <TableHead>Paths</TableHead>
                <TableHead>Primary</TableHead>
                <TableHead>Enabled on</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {packs.map((p) => {
                const hosts = usedBy(p.id);
                return (
                  <TableRow key={p.id}>
                    <TableCell className="font-mono text-xs">{p.id}</TableCell>
                    <TableCell>
                      <Badge variant={p.attack ? "destructive" : "outline"} className="font-mono text-[11px]">
                        {p.attack ? "attack" : p.type || "decoy"}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <StageBadge value={p.stage} />
                    </TableCell>
                    <TableCell className="tabular-nums">{p.paths}</TableCell>
                    <TableCell className="max-w-xs truncate font-mono text-xs">{p.primary_path || "—"}</TableCell>
                    <TableCell className="max-w-xs text-xs text-muted-foreground">
                      {hosts.length ? hosts.join(", ") : "no sites"}
                    </TableCell>
                  </TableRow>
                );
              })}
              {packs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                    No sinklet packs loaded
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
