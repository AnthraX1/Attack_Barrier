"use client";

import * as React from "react";

import { toast } from "sonner";

import { Field, NativeSelect } from "@/components/form-fields";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { fmtRel, shortId } from "@/lib/format";
import type { Canary, Client, Decoy, Sinklet, SSRFCanary } from "@/lib/types";

const emptySSRF: SSRFCanary = {
  role: "",
  access_key_id: "",
  secret_access_key: "",
  session_token: "",
};

function clientLabel(c: Client) {
  const ip = c.ip ? ` ${c.ip}` : "";
  return `${shortId(c.id, 10)}${ip}`;
}

function uniqueTypes(packs: Sinklet[], extra: string[]) {
  const out = new Set<string>();
  for (const p of packs) {
    if (p.type) out.add(p.type);
  }
  for (const t of extra) {
    if (t) out.add(t);
  }
  return [...out].sort();
}

export default function DecoysPage() {
  const [decoys, setDecoys] = React.useState<Decoy[]>([]);
  const [canaries, setCanaries] = React.useState<Canary[]>([]);
  const [clients, setClients] = React.useState<Client[]>([]);
  const [packs, setPacks] = React.useState<Sinklet[]>([]);
  const [ssrf, setSSRF] = React.useState<SSRFCanary>(emptySSRF);
  const [saving, setSaving] = React.useState(false);
  const [q, setQ] = React.useState("");
  const [editingDecoy, setEditingDecoy] = React.useState<string | null>(null);
  const [decoyDraft, setDecoyDraft] = React.useState({ decoy_type: "", path: "" });
  const [newDecoy, setNewDecoy] = React.useState({ client_id: "", decoy_type: "git", path: "" });
  const [editingCanary, setEditingCanary] = React.useState<string | null>(null);
  const [canaryDraft, setCanaryDraft] = React.useState({ name: "", value: "", decoy_type: "", client_id: "" });
  const [newCanary, setNewCanary] = React.useState({ client_id: "", decoy_type: "env", name: "", value: "" });

  const reload = React.useCallback(async () => {
    const [d, c, s, cl, sk] = await Promise.all([
      api.decoys(),
      api.canaries(),
      api.ssrfCanary(),
      api.clients(),
      api.sinklets(),
    ]);
    setDecoys(d.decoys ?? []);
    setCanaries(c.canaries ?? []);
    setSSRF({ ...emptySSRF, ...(s.ssrf_canary ?? {}) });
    setClients(cl.clients ?? []);
    setPacks(sk.sinklets ?? []);
  }, []);

  React.useEffect(() => {
    reload().catch(() => {
      setDecoys([]);
      setCanaries([]);
      setSSRF(emptySSRF);
    });
  }, [reload]);

  React.useEffect(() => {
    if (!newDecoy.client_id && clients[0]) {
      setNewDecoy((n) => ({ ...n, client_id: clients[0].id }));
    }
    if (!newCanary.client_id && clients[0]) {
      setNewCanary((n) => ({ ...n, client_id: clients[0].id }));
    }
  }, [clients, newDecoy.client_id, newCanary.client_id]);

  const types = uniqueTypes(packs, [
    ...decoys.map((d) => d.decoy_type),
    ...canaries.map((c) => c.decoy_type),
    newDecoy.decoy_type,
    newCanary.decoy_type,
    decoyDraft.decoy_type,
    canaryDraft.decoy_type,
  ]);

  async function saveSSRF() {
    setSaving(true);
    try {
      const { ssrf_canary } = await api.saveSSRFCanary(ssrf);
      setSSRF(ssrf_canary);
      toast.success("Canary credentials saved. The ssrf sinklet will overlay them on metadata-shaped fetch bait.");
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  async function clearSSRF() {
    setSaving(true);
    try {
      const { ssrf_canary } = await api.saveSSRFCanary(emptySSRF);
      setSSRF(ssrf_canary);
      toast.success("Cleared. The ssrf sinklet will use per-client HMAC bait.");
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Clear failed");
    } finally {
      setSaving(false);
    }
  }

  async function addDecoy() {
    if (!newDecoy.client_id || !newDecoy.decoy_type) {
      toast.error("Client and type are required");
      return;
    }
    try {
      await api.createDecoy(newDecoy);
      toast.success("Decoy assignment saved");
      setNewDecoy((n) => ({ ...n, path: "" }));
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Create failed");
    }
  }

  async function saveDecoy(id: string) {
    try {
      await api.saveDecoy(id, decoyDraft);
      toast.success("Assignment updated");
      setEditingDecoy(null);
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Save failed");
    }
  }

  async function removeDecoy(id: string) {
    if (!confirm("Delete this decoy assignment? Ensure will not replant it.")) return;
    try {
      await api.deleteDecoy(id);
      toast.success("Assignment deleted");
      if (editingDecoy === id) setEditingDecoy(null);
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  }

  async function addCanary() {
    if (!newCanary.client_id || !newCanary.name || !newCanary.value) {
      toast.error("Client, name, and value are required");
      return;
    }
    try {
      await api.saveCanary(newCanary);
      toast.success("Canary planted");
      setNewCanary((n) => ({ ...n, name: "", value: "" }));
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Create failed");
    }
  }

  async function saveCanaryRow(previous: string) {
    try {
      await api.saveCanary({ ...canaryDraft, previous_value: previous });
      toast.success("Canary updated");
      setEditingCanary(null);
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Save failed");
    }
  }

  async function removeCanary(value: string) {
    if (!confirm("Delete this canary? Ensure will not replant the HMAC value.")) return;
    try {
      await api.deleteCanary(value);
      toast.success("Canary deleted");
      if (editingCanary === value) setEditingCanary(null);
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  }

  const filtered = decoys.filter((d) =>
    `${d.decoy_type} ${d.path} ${d.client_id} ${d.decoy_id}`.toLowerCase().includes(q.toLowerCase()),
  );
  const filteredCanaries = canaries.filter((c) =>
    `${c.name} ${c.value} ${c.decoy_type} ${c.client_id}`.toLowerCase().includes(q.toLowerCase()),
  );

  return (
    <div>
      <PageHeader
        title="Decoys"
        description="Per-client decoy path assignments and planted canary values. Edits persist in the database; deleted plants stay gone. Optional AWS instance credentials overlay the ssrf sinklet's fake fetch responses."
        action={<Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter decoys and canaries" className="w-56" />}
      />

      <Card className="mb-6">
        <CardHeader>
          <CardTitle className="text-sm">SSRF fetch credentials</CardTitle>
          <CardDescription>
            Optional. When set, GET /internal/preview?url= and POST /internal/fetch overlay these keys
            onto inert instance-profile JSON if the requested url looks like metadata. Leave empty for
            per-client HMAC ASIA bait. Reuse against the origin trips immediately.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="IAM role">
              <Input
                value={ssrf.role ?? ""}
                onChange={(e) => setSSRF({ ...ssrf, role: e.target.value })}
                placeholder="app-instance"
                className="font-mono"
              />
            </Field>
            <Field label="Access key ID">
              <Input
                value={ssrf.access_key_id ?? ""}
                onChange={(e) => setSSRF({ ...ssrf, access_key_id: e.target.value })}
                placeholder="ASIA… or AKIA…"
                className="font-mono"
              />
            </Field>
            <Field label="Secret access key">
              <Input
                value={ssrf.secret_access_key ?? ""}
                onChange={(e) => setSSRF({ ...ssrf, secret_access_key: e.target.value })}
                placeholder="40-character secret"
                className="font-mono"
              />
            </Field>
            <Field label="Session token">
              <Input
                value={ssrf.session_token ?? ""}
                onChange={(e) => setSSRF({ ...ssrf, session_token: e.target.value })}
                placeholder="optional"
                className="font-mono"
              />
            </Field>
          </div>
          <div className="flex gap-2">
            <Button onClick={() => void saveSSRF()} disabled={saving}>
              {saving ? "Saving…" : "Save credentials"}
            </Button>
            <Button variant="outline" onClick={() => void clearSSRF()} disabled={saving}>
              Clear
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card className="mb-6">
        <CardHeader>
          <CardTitle className="text-sm">Assignments</CardTitle>
          <CardDescription>One path per decoy type per client. Changing the path is live on the next request.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_8rem_minmax(0,1.4fr)_auto]">
            <Field label="Client">
              <NativeSelect
                value={newDecoy.client_id}
                onChange={(e) => setNewDecoy({ ...newDecoy, client_id: e.target.value })}
              >
                {clients.length === 0 && <option value="">No clients yet</option>}
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>
                    {clientLabel(c)}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field label="Type">
              <NativeSelect
                value={newDecoy.decoy_type}
                onChange={(e) => setNewDecoy({ ...newDecoy, decoy_type: e.target.value })}
              >
                {types.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field label="Path">
              <Input
                value={newDecoy.path}
                onChange={(e) => setNewDecoy({ ...newDecoy, path: e.target.value })}
                placeholder="blank = HMAC path"
                className="font-mono"
              />
            </Field>
            <div className="flex items-end">
              <Button onClick={() => void addDecoy()} disabled={!newDecoy.client_id}>
                Add
              </Button>
            </div>
          </div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Type</TableHead>
                <TableHead>Path</TableHead>
                <TableHead>Client</TableHead>
                <TableHead>Assignment</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="w-36" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((d) => (
                <TableRow key={d.id}>
                  <TableCell>
                    {editingDecoy === d.id ? (
                      <NativeSelect
                        value={decoyDraft.decoy_type}
                        onChange={(e) => setDecoyDraft({ ...decoyDraft, decoy_type: e.target.value })}
                      >
                        {uniqueTypes(packs, [decoyDraft.decoy_type, d.decoy_type]).map((t) => (
                          <option key={t} value={t}>
                            {t}
                          </option>
                        ))}
                      </NativeSelect>
                    ) : (
                      <Badge variant="outline" className="font-mono text-[11px]">
                        {d.decoy_type}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="max-w-md font-mono text-xs">
                    {editingDecoy === d.id ? (
                      <Input
                        value={decoyDraft.path}
                        onChange={(e) => setDecoyDraft({ ...decoyDraft, path: e.target.value })}
                        className="font-mono"
                      />
                    ) : (
                      <span className="truncate">{d.path}</span>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{shortId(d.client_id)}</TableCell>
                  <TableCell className="font-mono text-xs">{shortId(d.decoy_id, 12)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{fmtRel(d.created_at)}</TableCell>
                  <TableCell className="text-right">
                    {editingDecoy === d.id ? (
                      <div className="flex justify-end gap-1">
                        <Button size="xs" onClick={() => void saveDecoy(d.id)}>
                          Save
                        </Button>
                        <Button size="xs" variant="ghost" onClick={() => setEditingDecoy(null)}>
                          Cancel
                        </Button>
                      </div>
                    ) : (
                      <div className="flex justify-end gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => {
                            setEditingDecoy(d.id);
                            setDecoyDraft({ decoy_type: d.decoy_type, path: d.path });
                          }}
                        >
                          Edit
                        </Button>
                        <Button size="xs" variant="destructive" onClick={() => void removeDecoy(d.id)}>
                          Delete
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
              {filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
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
          <CardDescription>
            Stored values the proxy plants in sinklet bodies. Changing a value overlays HMAC bait on the next
            request. Deleting a name keeps Ensure from putting the HMAC back.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_8rem_8rem_minmax(0,1.4fr)_auto]">
            <Field label="Client">
              <NativeSelect
                value={newCanary.client_id}
                onChange={(e) => setNewCanary({ ...newCanary, client_id: e.target.value })}
              >
                {clients.length === 0 && <option value="">No clients yet</option>}
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>
                    {clientLabel(c)}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field label="Type">
              <NativeSelect
                value={newCanary.decoy_type}
                onChange={(e) => setNewCanary({ ...newCanary, decoy_type: e.target.value })}
              >
                {types.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </NativeSelect>
            </Field>
            <Field label="Name">
              <Input
                value={newCanary.name}
                onChange={(e) => setNewCanary({ ...newCanary, name: e.target.value })}
                placeholder="db_password"
                className="font-mono"
              />
            </Field>
            <Field label="Value">
              <Input
                value={newCanary.value}
                onChange={(e) => setNewCanary({ ...newCanary, value: e.target.value })}
                placeholder="secret"
                className="font-mono"
              />
            </Field>
            <div className="flex items-end">
              <Button onClick={() => void addCanary()} disabled={!newCanary.client_id}>
                Add
              </Button>
            </div>
          </div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Value</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Client</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="w-36" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredCanaries.map((c) => (
                <TableRow key={`${c.value}-${c.client_id}`}>
                  <TableCell className="text-xs">
                    {editingCanary === c.value ? (
                      <Input
                        value={canaryDraft.name}
                        onChange={(e) => setCanaryDraft({ ...canaryDraft, name: e.target.value })}
                        className="font-mono"
                      />
                    ) : (
                      c.name
                    )}
                  </TableCell>
                  <TableCell className="max-w-xs font-mono text-xs">
                    {editingCanary === c.value ? (
                      <Input
                        value={canaryDraft.value}
                        onChange={(e) => setCanaryDraft({ ...canaryDraft, value: e.target.value })}
                        className="font-mono"
                      />
                    ) : (
                      <span className="truncate">{c.value}</span>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {editingCanary === c.value ? (
                      <NativeSelect
                        value={canaryDraft.decoy_type}
                        onChange={(e) => setCanaryDraft({ ...canaryDraft, decoy_type: e.target.value })}
                      >
                        {uniqueTypes(packs, [canaryDraft.decoy_type, c.decoy_type]).map((t) => (
                          <option key={t} value={t}>
                            {t}
                          </option>
                        ))}
                      </NativeSelect>
                    ) : (
                      c.decoy_type
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{shortId(c.client_id)}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{fmtRel(c.created_at)}</TableCell>
                  <TableCell className="text-right">
                    {editingCanary === c.value ? (
                      <div className="flex justify-end gap-1">
                        <Button size="xs" onClick={() => void saveCanaryRow(c.value)}>
                          Save
                        </Button>
                        <Button size="xs" variant="ghost" onClick={() => setEditingCanary(null)}>
                          Cancel
                        </Button>
                      </div>
                    ) : (
                      <div className="flex justify-end gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => {
                            setEditingCanary(c.value);
                            setCanaryDraft({
                              name: c.name,
                              value: c.value,
                              decoy_type: c.decoy_type,
                              client_id: c.client_id,
                            });
                          }}
                        >
                          Edit
                        </Button>
                        <Button size="xs" variant="destructive" onClick={() => void removeCanary(c.value)}>
                          Delete
                        </Button>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
              {filteredCanaries.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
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
