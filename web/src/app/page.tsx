"use client";

import { useEffect } from "react";

import { auth } from "@/lib/auth";

export default function HomePage() {
  useEffect(() => {
    window.location.replace(auth.getToken() ? "/dashboard" : "/login");
  }, []);
  return <div className="flex min-h-dvh items-center justify-center text-sm text-muted-foreground">Loading…</div>;
}
