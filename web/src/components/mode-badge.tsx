import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const MODE_CLASS: Record<string, string> = {
  "pass-through": "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
  labyrinth: "border-violet-500/30 bg-violet-500/10 text-violet-600 dark:text-violet-400",
  block: "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400",
  honeypot: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400",
  attack: "border-orange-500/30 bg-orange-500/10 text-orange-600 dark:text-orange-400",
};

const POLICY_CLASS: Record<string, string> = {
  observe: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
  enforce: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400",
};

export function ModeBadge({ value }: { value?: string }) {
  const v = value || "pass-through";
  return (
    <Badge variant="outline" className={cn("font-mono text-[11px] capitalize", MODE_CLASS[v])}>
      {v}
    </Badge>
  );
}

export function PolicyBadge({ value }: { value?: string }) {
  const v = value || "observe";
  return (
    <Badge variant="outline" className={cn("font-mono text-[11px] capitalize", POLICY_CLASS[v])}>
      {v}
    </Badge>
  );
}

export function StageBadge({ value }: { value?: string }) {
  return (
    <Badge variant="secondary" className="font-mono text-[11px]">
      {value || "observe"}
    </Badge>
  );
}
