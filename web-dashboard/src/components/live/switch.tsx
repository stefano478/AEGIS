"use client";

import { useLive } from "@/lib/live-state";
import { LiveGate } from "./common";

export function LiveSwitch({ demo, live }: { demo: React.ReactNode; live: React.ReactNode }) {
  const { mode } = useLive();
  return mode === "live" ? <LiveGate>{live}</LiveGate> : demo;
}
