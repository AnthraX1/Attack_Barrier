"use client";

import { Monitor, Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";

import { Button } from "@/components/ui/button";

export function ThemeSwitcher() {
  const { theme, setTheme, resolvedTheme } = useTheme();

  const cycleTheme = () => {
    const order = ["light", "dark", "system"] as const;
    const current = (theme as (typeof order)[number]) || "dark";
    const idx = order.indexOf(current);
    setTheme(order[(idx + 1) % order.length]);
  };

  return (
    <Button size="icon" variant="ghost" onClick={cycleTheme} aria-label={`Theme: ${theme ?? "dark"}`}>
      {theme === "system" ? (
        <Monitor />
      ) : resolvedTheme === "dark" ? (
        <Sun />
      ) : (
        <Moon />
      )}
    </Button>
  );
}
