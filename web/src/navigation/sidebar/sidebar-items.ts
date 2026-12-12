import {
  Activity,
  Ghost,
  LayoutDashboard,
  type LucideIcon,
  Radio,
  ScrollText,
  Settings2,
  Shield,
  Users,
  Waypoints,
} from "lucide-react";

export interface NavMainLinkItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
}

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainLinkItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "Operations",
    items: [
      { id: "dashboard", title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      { id: "logs", title: "Logs", url: "/logs", icon: ScrollText },
      { id: "groups", title: "Groups", url: "/groups", icon: Waypoints },
      { id: "clients", title: "Clients", url: "/clients", icon: Users },
      { id: "trips", title: "Trips", url: "/trips", icon: Activity },
    ],
  },
  {
    id: 2,
    label: "Deception",
    items: [
      { id: "decoys", title: "Decoys", url: "/decoys", icon: Ghost },
      { id: "sinklets", title: "Sinklets", url: "/sinklets", icon: Radio },
      { id: "sites", title: "Sites", url: "/sites", icon: Shield },
    ],
  },
  {
    id: 3,
    label: "System",
    items: [{ id: "settings", title: "Settings", url: "/settings", icon: Settings2 }],
  },
];
