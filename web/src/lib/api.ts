import { auth } from "@/lib/auth";
import type { Canary, Client, Decoy, Group, Metrics, Settings, Sinklet, Site, SSRFCanary, Status, Trip } from "@/lib/types";

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const token = auth.getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) {
    auth.clearToken();
    if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
      window.location.href = "/login";
    }
    throw new Error("unauthorized");
  }
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(text.trim() || `${res.status} ${res.statusText}`);
  }
  return (await res.json()) as T;
}

export const api = {
  login(username: string, password: string) {
    return request<{ ok: boolean; token: string; username: string }>("/api/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },
  me() {
    return request<{ ok: boolean; username: string; role: string }>("/api/me");
  },
  status() {
    return request<Status>("/api/status");
  },
  metrics() {
    return request<{ ok: boolean; metrics: Metrics }>("/api/metrics");
  },
  groups() {
    return request<{ ok: boolean; groups: Group[] }>("/api/groups");
  },
  clients() {
    return request<{ ok: boolean; clients: Client[] }>("/api/clients");
  },
  trips(params?: { q?: string; hostname?: string; type?: string; has_log?: boolean; since?: number; limit?: number }) {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.hostname) qs.set("hostname", params.hostname);
    if (params?.type) qs.set("type", params.type);
    if (params?.has_log) qs.set("has_log", "1");
    if (params?.since) qs.set("since", String(params.since));
    if (params?.limit) qs.set("limit", String(params.limit));
    const query = qs.toString();
    const suffix = query ? `?${query}` : "";
    return request<{ ok: boolean; trips: Trip[] }>(`/api/trips${suffix}`);
  },
  trip(id: string) {
    return request<{ ok: boolean; trip: Trip }>(`/api/trips/${encodeURIComponent(id)}`);
  },
  decoys() {
    return request<{ ok: boolean; decoys: Decoy[] }>("/api/decoys");
  },
  createDecoy(body: { client_id: string; decoy_type: string; path?: string }) {
    return request<{ ok: boolean; decoy: Decoy }>("/api/decoys", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  saveDecoy(id: string, body: { decoy_type?: string; path?: string }) {
    return request<{ ok: boolean; decoy: Decoy }>(`/api/decoys/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
  deleteDecoy(id: string) {
    return request<{ ok: boolean }>(`/api/decoys/${encodeURIComponent(id)}`, { method: "DELETE" });
  },
  canaries() {
    return request<{ ok: boolean; canaries: Canary[] }>("/api/canaries");
  },
  saveCanary(body: { value: string; previous_value?: string; client_id: string; decoy_type?: string; name: string }) {
    return request<{ ok: boolean; canary: Canary }>("/api/canaries", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
  deleteCanary(value: string) {
    return request<{ ok: boolean }>("/api/canaries", {
      method: "DELETE",
      body: JSON.stringify({ value }),
    });
  },
  ssrfCanary() {
    return request<{ ok: boolean; ssrf_canary: SSRFCanary }>("/api/ssrf-canary");
  },
  saveSSRFCanary(body: SSRFCanary) {
    return request<{ ok: boolean; ssrf_canary: SSRFCanary }>("/api/ssrf-canary", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
  sinklets() {
    return request<{ ok: boolean; sinklets: Sinklet[] }>("/api/sinklets");
  },
  sites() {
    return request<{ ok: boolean; sites: Site[] }>("/api/sites");
  },
  createSite(body: Partial<Site>) {
    return request<{ ok: boolean; site: Site }>("/api/sites", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  saveSite(hostname: string, body: Partial<Site>) {
    return request<{ ok: boolean; site: Site }>(`/api/sites/${encodeURIComponent(hostname)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
  deleteSite(hostname: string) {
    return request<{ ok: boolean }>(`/api/sites/${encodeURIComponent(hostname)}`, { method: "DELETE" });
  },
  settings() {
    return request<{ ok: boolean; settings: Settings }>("/api/settings");
  },
  saveSettings(body: Settings) {
    return request<{ ok: boolean; settings: Settings }>("/api/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
};
