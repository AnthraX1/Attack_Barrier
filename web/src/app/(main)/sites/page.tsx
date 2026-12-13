"use client";

import * as React from "react";

import { toast } from "sonner";

import { Field, MODES, NativeSelect, POLICIES } from "@/components/form-fields";
import { ModeBadge, PolicyBadge } from "@/components/mode-badge";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Settings, Sinklet, Site, SiteDecoy } from "@/lib/types";

function emptySite(defaults?: Settings): Site {
  return {
    hostname: "",
    origin: "http://127.0.0.1:9000",
    preserve_host: true,
    inject_comments: true,
    sinklet_ids: defaults?.default_sinklet_ids ?? [],
    origin_route_denylist: [],
    decoys: [
      { type: "git", path: "/.git/HEAD" },
      { type: "env", path: "/.env" },
    ],
    policy: defaults?.policy ?? "observe",
    default_mode: defaults?.default_mode ?? "pass-through",
    after_trip: defaults?.after_trip ?? "labyrinth",
    trip_threshold: defaults?.trip_threshold ?? 2,
    isolate_origin: defaults?.isolate_origin ?? "",
    attack_mode_acknowledged: defaults?.attack_mode_acknowledged ?? false,
  };
}

function packById(packs: Sinklet[], id: string) {
  return packs.find((p) => p.id === id);
}

function sinkletPathRows(draft: Site, packs: Sinklet[]): { id: string; type: string; path: string }[] {
  return (draft.sinklet_ids ?? []).flatMap((id) => {
    const p = packById(packs, id);
    if (!p) return [];
    const typed = (draft.decoys ?? []).find((d) => d.type === p.type)?.path;
    const path = draft.sinklet_paths?.[id] || typed || p.primary_path || "";
    return [{ id, type: p.type, path }];
  });
}

function extraDecoys(draft: Site, packs: Sinklet[]): SiteDecoy[] {
  const packTypes = new Set(
    (draft.sinklet_ids ?? []).map((id) => packById(packs, id)?.type).filter((t): t is string => Boolean(t)),
  );
  return (draft.decoys ?? []).filter((d) => d.type && !packTypes.has(d.type));
}

function collectDecoys(draft: Site, packs: Sinklet[]): SiteDecoy[] {
  const rows: SiteDecoy[] = sinkletPathRows(draft, packs).map((r) => ({ type: r.type, path: r.path }));
  const seen = new Set(rows.map((d) => d.type));
  for (const d of extraDecoys(draft, packs)) {
    if (!d.type || seen.has(d.type)) continue;
    seen.add(d.type);
    rows.push(d);
  }
  return rows.filter((d) => d.path);
}

function parseLines(text: string): string[] {
  return text
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

export default function SitesPage() {
  const [sites, setSites] = React.useState<Site[]>([]);
  const [packs, setPacks] = React.useState<Sinklet[]>([]);
  const [defaults, setDefaults] = React.useState<Settings | null>(null);
  const [draft, setDraft] = React.useState<Site | null>(null);
  const [creating, setCreating] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const reload = React.useCallback(async () => {
    const [s, p, st] = await Promise.all([api.sites(), api.sinklets(), api.settings()]);
    setSites(s.sites ?? []);
    setPacks(p.sinklets ?? []);
    setDefaults(st.settings);
  }, []);

  React.useEffect(() => {
    reload().catch(() => toast.error("Could not load sites"));
  }, [reload]);

  function open(site: Site) {
    setCreating(false);
    setDraft({ ...site, sinklet_ids: site.sinklet_ids ?? [], decoys: site.decoys ?? [], origin_route_denylist: site.origin_route_denylist ?? [] });
  }

  async function save() {
    if (!draft) return;
    setSaving(true);
    try {
      const decoys = collectDecoys(draft, packs);
      const sinklet_paths: Record<string, string> = {};
      for (const row of sinkletPathRows(draft, packs)) {
        if (row.path) sinklet_paths[row.id] = row.path;
      }
      const body = {
        ...draft,
        decoys,
        sinklet_paths,
        sinklet_ids: draft.sinklet_ids,
        origin_route_denylist: draft.origin_route_denylist,
      };
      if (creating) {
        await api.createSite(body);
        toast.success("Site created");
      } else {
        await api.saveSite(draft.hostname, body);
        toast.success("Site saved — proxy uses it immediately");
      }
      setDraft(null);
      setCreating(false);
      await reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  async function remove(hostname: string) {
    if (!confirm(`Delete site ${hostname}?`)) return;
    try {
      await api.deleteSite(hostname);
      toast.success("Site deleted");
      if (draft?.hostname === hostname) setDraft(null);
      await reload();
    } catch {
      toast.error("Delete failed");
    }
  }

  return (
    <div>
      <PageHeader
        title="Sites"
        description="Per-site origin, sinklets, and mode live in SQLite. Saving updates the running proxy without a restart. sites.yaml only seeds new hostnames."
        action={
          <Button
            onClick={() => {
              setCreating(true);
              setDraft(emptySite(defaults ?? undefined));
            }}
          >
            Add site
          </Button>
        }
      />

      <div className="grid gap-4 xl:grid-cols-[1fr_28rem]">
        <div className="grid gap-4 lg:grid-cols-2">
          {sites.map((s) => (
            <Card
              key={s.hostname}
              className="cursor-pointer transition-colors hover:bg-muted/40"
              onClick={() => open(s)}
            >
              <CardHeader>
                <CardTitle className="font-mono text-base">{s.hostname}</CardTitle>
                <CardDescription className="font-mono">{s.origin}</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                <PolicyBadge value={s.policy} />
                <ModeBadge value={s.after_trip} />
                <span className="text-xs text-muted-foreground">{s.sinklet_ids?.length ?? 0} sinklets</span>
              </CardContent>
            </Card>
          ))}
          {sites.length === 0 && (
            <Card>
              <CardContent className="py-12 text-center text-sm text-muted-foreground">No sites yet</CardContent>
            </Card>
          )}
        </div>

        {draft && (
          <Card>
            <CardHeader>
              <CardTitle>{creating ? "New site" : draft.hostname}</CardTitle>
              <CardDescription>Changes apply on save. Attack/isolate still requires an origin and acknowledgement.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {creating && (
                <Field label="Hostname">
                  <Input value={draft.hostname} onChange={(e) => setDraft({ ...draft, hostname: e.target.value })} />
                </Field>
              )}
              <Field label="Origin">
                <Input value={draft.origin} onChange={(e) => setDraft({ ...draft, origin: e.target.value })} />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Policy">
                  <NativeSelect value={draft.policy} onChange={(e) => setDraft({ ...draft, policy: e.target.value })}>
                    {POLICIES.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field label="After trip">
                  <NativeSelect value={draft.after_trip} onChange={(e) => setDraft({ ...draft, after_trip: e.target.value })}>
                    {MODES.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field label="Default mode">
                  <NativeSelect
                    value={draft.default_mode}
                    onChange={(e) => setDraft({ ...draft, default_mode: e.target.value })}
                  >
                    {MODES.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field label="Trip threshold">
                  <Input
                    type="number"
                    min={1}
                    value={draft.trip_threshold}
                    onChange={(e) => setDraft({ ...draft, trip_threshold: Number(e.target.value) || 1 })}
                  />
                </Field>
              </div>
              <Field label="Isolate origin (attack mode)">
                <Input
                  value={draft.isolate_origin}
                  onChange={(e) => setDraft({ ...draft, isolate_origin: e.target.value })}
                  placeholder="http://127.0.0.1:9100"
                />
              </Field>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={draft.preserve_host}
                  onChange={(e) => setDraft({ ...draft, preserve_host: e.target.checked })}
                />
                Preserve Host header
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={draft.inject_comments}
                  onChange={(e) => setDraft({ ...draft, inject_comments: e.target.checked })}
                />
                Inject inert HTML comments
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={draft.attack_mode_acknowledged}
                  onChange={(e) => setDraft({ ...draft, attack_mode_acknowledged: e.target.checked })}
                />
                Acknowledge isolate/attack mode
              </label>
              <Field label="Sinklets">
                <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border p-2">
                  {packs.map((p) => {
                    const on = draft.sinklet_ids.includes(p.id);
                    return (
                      <label key={p.id} className="flex items-center gap-2 text-xs">
                        <input
                          type="checkbox"
                          checked={on}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...draft.sinklet_ids, p.id]
                              : draft.sinklet_ids.filter((id) => id !== p.id);
                            setDraft({ ...draft, sinklet_ids: next });
                          }}
                        />
                        <span className="font-mono">{p.id}</span>
                        {p.attack && <span className="text-destructive">attack</span>}
                      </label>
                    );
                  })}
                </div>
              </Field>
              <Field label="Decoy paths">
                <p className="text-[11px] text-muted-foreground">
                  One path per enabled sinklet on this hostname. Saving remaps the pack and client assignments.
                </p>
                <div className="space-y-2 rounded-lg border p-2">
                  {sinkletPathRows(draft, packs).map((row) => (
                    <div key={row.id} className="grid grid-cols-[7.5rem_minmax(0,1fr)] items-center gap-2">
                      <span className="truncate font-mono text-[11px] text-muted-foreground">{row.id}</span>
                      <Input
                        value={row.path}
                        onChange={(e) => {
                          const path = e.target.value;
                          setDraft({
                            ...draft,
                            sinklet_paths: { ...(draft.sinklet_paths ?? {}), [row.id]: path },
                            decoys: [
                              ...extraDecoys(draft, packs),
                              ...sinkletPathRows(draft, packs).map((r) =>
                                r.id === row.id ? { type: r.type, path } : { type: r.type, path: r.path },
                              ),
                            ],
                          });
                        }}
                        className="font-mono"
                      />
                    </div>
                  ))}
                  {extraDecoys(draft, packs).map((d, i) => (
                    <div key={`extra-${d.type}-${i}`} className="grid grid-cols-[7.5rem_minmax(0,1fr)_auto] items-center gap-2">
                      <Input
                        value={d.type}
                        onChange={(e) => {
                          const extra = extraDecoys(draft, packs).map((x, j) =>
                            j === i ? { ...x, type: e.target.value } : x,
                          );
                          setDraft({
                            ...draft,
                            decoys: [
                              ...sinkletPathRows(draft, packs).map((r) => ({ type: r.type, path: r.path })),
                              ...extra,
                            ],
                          });
                        }}
                        className="font-mono"
                      />
                      <Input
                        value={d.path}
                        onChange={(e) => {
                          const extra = extraDecoys(draft, packs).map((x, j) =>
                            j === i ? { ...x, path: e.target.value } : x,
                          );
                          setDraft({
                            ...draft,
                            decoys: [
                              ...sinkletPathRows(draft, packs).map((r) => ({ type: r.type, path: r.path })),
                              ...extra,
                            ],
                          });
                        }}
                        className="font-mono"
                      />
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            decoys: [
                              ...sinkletPathRows(draft, packs).map((r) => ({ type: r.type, path: r.path })),
                              ...extraDecoys(draft, packs).filter((_, j) => j !== i),
                            ],
                          })
                        }
                      >
                        Remove
                      </Button>
                    </div>
                  ))}
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      setDraft({
                        ...draft,
                        decoys: [
                          ...sinkletPathRows(draft, packs).map((r) => ({ type: r.type, path: r.path })),
                          ...extraDecoys(draft, packs),
                          { type: "decoy", path: "/" },
                        ],
                      })
                    }
                  >
                    Add extra path
                  </Button>
                </div>
              </Field>
              <Field label="Origin route denylist (one path per line)">
                <Textarea
                  value={(draft.origin_route_denylist ?? []).join("\n")}
                  onChange={(e) => setDraft({ ...draft, origin_route_denylist: parseLines(e.target.value) })}
                />
              </Field>
              <div className="flex gap-2">
                <Button onClick={() => void save()} disabled={saving || !draft.hostname || !draft.origin}>
                  {saving ? "Saving…" : "Save"}
                </Button>
                <Button variant="outline" onClick={() => { setDraft(null); setCreating(false); }}>
                  Cancel
                </Button>
                {!creating && (
                  <Button variant="destructive" onClick={() => void remove(draft.hostname)}>
                    Delete
                  </Button>
                )}
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
