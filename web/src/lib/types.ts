export interface StatusCounts {
  clients: number;
  groups: number;
  trips: number;
  decoys: number;
  canaries: number;
  sinklets: number;
  sites: number;
}

export interface NamedCount {
  name: string;
  count: number;
}

export interface MetricPoint {
  bucket: number;
  count: number;
}

export interface Metrics {
  counts: StatusCounts;
  last_24h: number;
  last_7d: number;
  unique_hosts: number;
  unique_ips: number;
  http_logs: number;
  canary_trips: number;
  decoy_trips: number;
  tripped_groups: number;
  by_type: NamedCount[];
  by_host: NamedCount[];
  by_ip: NamedCount[];
  hourly: MetricPoint[];
  daily: MetricPoint[];
}

export interface Group {
  id: string;
  token?: string;
  stage: string;
  mode: string;
  trip_reason: string;
  ips?: string[];
  created_at?: number;
  updated_at?: number;
}

export interface Status {
  ok: boolean;
  phase: number;
  policy: string;
  default_mode: string;
  after_trip: string;
  isolate_origin?: string;
  attack_mode_acknowledged: boolean;
  llm_enabled: boolean;
  trip_threshold: number;
  public_listen?: string;
  admin_listen?: string;
  cookie_name?: string;
  counts: StatusCounts;
  groups: Group[];
}

export interface Client {
  id: string;
  ip: string;
  user_agent: string;
  created_at: number;
  last_seen_at: number;
}

export interface Trip {
  id: string;
  client_id: string;
  group_id: string;
  decoy_type: string;
  ip: string;
  path: string;
  hostname: string;
  method: string;
  url: string;
  http_log: string;
  body_truncated: boolean;
  created_at: number;
}

export interface Decoy {
  id: string;
  client_id: string;
  decoy_type: string;
  decoy_id: string;
  path: string;
  created_at: number;
}

export interface Canary {
  value: string;
  client_id: string;
  decoy_type: string;
  name: string;
  created_at: number;
}

export interface SSRFCanary {
  role: string;
  access_key_id: string;
  secret_access_key: string;
  session_token: string;
}

export interface Sinklet {
  id: string;
  type: string;
  stage: string;
  groups: string[];
  paths: number;
  attack: boolean;
  primary_path?: string;
}

export interface SiteDecoy {
  type: string;
  path: string;
}

export interface Site {
  hostname: string;
  origin: string;
  preserve_host: boolean;
  inject_comments: boolean;
  sinklet_ids: string[];
  sinklet_groups?: string[];
  origin_route_denylist: string[];
  decoys: SiteDecoy[];
  sinklet_paths?: Record<string, string>;
  policy: string;
  default_mode: string;
  after_trip: string;
  trip_threshold: number;
  isolate_origin: string;
  attack_mode_acknowledged: boolean;
  created_at?: number;
  updated_at?: number;
}

export interface Settings {
  policy: string;
  default_mode: string;
  after_trip: string;
  trip_threshold: number;
  isolate_origin: string;
  attack_mode_acknowledged: boolean;
  default_sinklet_ids: string[];
}
