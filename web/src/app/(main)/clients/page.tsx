"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { fmtRel, fmtTime, shortId } from "@/lib/format";
import type { Client } from "@/lib/types";

export default function ClientsPage() {
  const [clients, setClients] = React.useState<Client[]>([]);
  const [q, setQ] = React.useState("");

  React.useEffect(() => {
    api.clients().then((r) => setClients(r.clients ?? [])).catch(() => setClients([]));
  }, []);

  const filtered = clients.filter((c) => `${c.id} ${c.ip} ${c.user_agent}`.toLowerCase().includes(q.toLowerCase()));

  return (
    <div>
      <PageHeader
        title="Clients"
        description="SQLite identities resolved by cookie, HMAC token, or IP + User-Agent. Cookie and seed stay off this API."
        action={<Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter clients" className="w-56" />}
      />
      <Card>
        <CardContent className="pt-4">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>ID</TableHead>
                <TableHead>IP</TableHead>
                <TableHead>User-Agent</TableHead>
                <TableHead>Seen</TableHead>
                <TableHead>Created</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((c) => (
                <TableRow key={c.id}>
                  <TableCell className="font-mono text-xs">{shortId(c.id, 12)}</TableCell>
                  <TableCell className="font-mono text-xs">{c.ip || "—"}</TableCell>
                  <TableCell className="max-w-md truncate text-xs" title={c.user_agent}>
                    {c.user_agent || "—"}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground" title={fmtTime(c.last_seen_at)}>
                    {fmtRel(c.last_seen_at)}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{fmtRel(c.created_at)}</TableCell>
                </TableRow>
              ))}
              {filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                    No clients yet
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
