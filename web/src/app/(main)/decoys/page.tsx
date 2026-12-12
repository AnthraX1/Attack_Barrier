"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { fmtRel, shortId } from "@/lib/format";
import type { Canary, Decoy } from "@/lib/types";

export default function DecoysPage() {
  const [decoys, setDecoys] = React.useState<Decoy[]>([]);
  const [canaries, setCanaries] = React.useState<Canary[]>([]);
  const [q, setQ] = React.useState("");

  React.useEffect(() => {
    Promise.all([api.decoys(), api.canaries()])
      .then(([d, c]) => {
        setDecoys(d.decoys ?? []);
        setCanaries(c.canaries ?? []);
      })
      .catch(() => {
        setDecoys([]);
        setCanaries([]);
      });
  }, []);

  const filtered = decoys.filter((d) =>
    `${d.decoy_type} ${d.path} ${d.client_id} ${d.decoy_id}`.toLowerCase().includes(q.toLowerCase()),
  );

  return (
    <div>
      <PageHeader
        title="Decoys"
        description="Per-client decoy path assignments and planted canary values. Paths listed here are answered locally and never forwarded."
        action={<Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter decoys" className="w-56" />}
      />

      <Card className="mb-6">
        <CardHeader>
          <CardTitle className="text-sm">Assignments</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Type</TableHead>
                <TableHead>Path</TableHead>
                <TableHead>Client</TableHead>
                <TableHead>Assignment</TableHead>
                <TableHead>Created</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((d) => (
                <TableRow key={d.id}>
                  <TableCell>
                    <Badge variant="outline" className="font-mono text-[11px]">
                      {d.decoy_type}
                    </Badge>
                  </TableCell>
                  <TableCell className="max-w-md truncate font-mono text-xs">{d.path}</TableCell>
                  <TableCell className="font-mono text-xs">{shortId(d.client_id)}</TableCell>
                  <TableCell className="font-mono text-xs">{shortId(d.decoy_id, 12)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{fmtRel(d.created_at)}</TableCell>
                </TableRow>
              ))}
              {filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                    No decoy assignments yet
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Canaries</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Value</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Client</TableHead>
                <TableHead>Created</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {canaries.map((c) => (
                <TableRow key={`${c.value}-${c.client_id}`}>
                  <TableCell className="text-xs">{c.name}</TableCell>
                  <TableCell className="max-w-xs truncate font-mono text-xs">{c.value}</TableCell>
                  <TableCell className="font-mono text-xs">{c.decoy_type}</TableCell>
                  <TableCell className="font-mono text-xs">{shortId(c.client_id)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{fmtRel(c.created_at)}</TableCell>
                </TableRow>
              ))}
              {canaries.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                    No canaries planted yet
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
