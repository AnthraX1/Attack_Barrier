"use client";

import * as React from "react";

import { toast } from "sonner";

import { Field, MODES, NativeSelect, POLICIES } from "@/components/form-fields";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { Settings, Sinklet, Status } from "@/lib/types";

export default function SettingsPage() {
  const [status, setStatus] = React.useState<Status | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [packs, setPacks] = React.useState<Sinklet[]>([]);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    Promise.all([api.status(), api.settings(), api.sinklets()])
      .then(([st, s, p]) => {
        setStatus(st);
        setSettings(s.settings);
        setPacks(p.sinklets ?? []);
      })
      .catch(() => toast.error("Could not load settings"));
  }, []);

  async function save() {
    if (!settings) return;
    setSaving(true);
    try {
      const { settings: next } = await api.saveSettings(settings);
      setSettings(next);
      toast.success("Defaults saved. New sites inherit these values; existing sites keep their own.");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Listeners stay in config.yaml. Mode and sinklet defaults live in SQLite and seed new sites. Edit a site to change a running hostname."
      />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Runtime</CardTitle>
            <CardDescription>Process bind addresses. Restart required to change these.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <Row label="Public proxy">{status?.public_listen || "—"}</Row>
            <Row label="Admin console">{status?.admin_listen || "—"}</Row>
            <Row label="Identity cookie">
              <span className="font-mono">{status?.cookie_name || "sid"}</span>
            </Row>
            <Row label="LLM">
              <Badge variant={status?.llm_enabled ? "default" : "secondary"}>{status?.llm_enabled ? "on" : "off"}</Badge>
            </Row>
          </CardContent>
        </Card>

        {settings && (
          <Card>
            <CardHeader>
              <CardTitle>Defaults for new sites</CardTitle>
              <CardDescription>Saved to the database. Does not rewrite sites you already configured.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <Field label="Policy">
                  <NativeSelect
                    value={settings.policy}
                    onChange={(e) => setSettings({ ...settings, policy: e.target.value })}
                  >
                    {POLICIES.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field label="After trip">
                  <NativeSelect
                    value={settings.after_trip}
                    onChange={(e) => setSettings({ ...settings, after_trip: e.target.value })}
                  >
                    {MODES.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                <Field label="Default mode">
                  <NativeSelect
                    value={settings.default_mode}
                    onChange={(e) => setSettings({ ...settings, default_mode: e.target.value })}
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
                    value={settings.trip_threshold}
                    onChange={(e) => setSettings({ ...settings, trip_threshold: Number(e.target.value) || 1 })}
                  />
                </Field>
              </div>
              <Field label="Isolate origin">
                <Input
                  value={settings.isolate_origin}
                  onChange={(e) => setSettings({ ...settings, isolate_origin: e.target.value })}
                  placeholder="http://127.0.0.1:9100"
                />
              </Field>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={settings.attack_mode_acknowledged}
                  onChange={(e) => setSettings({ ...settings, attack_mode_acknowledged: e.target.checked })}
                />
                Acknowledge isolate/attack mode for new sites
              </label>
              <Field label="Default sinklets">
                <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border p-2">
                  {packs.map((p) => {
                    const on = settings.default_sinklet_ids.includes(p.id);
                    return (
                      <label key={p.id} className="flex items-center gap-2 text-xs">
                        <input
                          type="checkbox"
                          checked={on}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...settings.default_sinklet_ids, p.id]
                              : settings.default_sinklet_ids.filter((id) => id !== p.id);
                            setSettings({ ...settings, default_sinklet_ids: next });
                          }}
                        />
                        <span className="font-mono">{p.id}</span>
                      </label>
                    );
                  })}
                </div>
              </Field>
              <Button onClick={() => void save()} disabled={saving}>
                {saving ? "Saving…" : "Save defaults"}
              </Button>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b py-3 last:border-0">
      <span className="text-muted-foreground">{label}</span>
      <div>{children}</div>
    </div>
  );
}
