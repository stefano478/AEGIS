"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { LiveCall, LiveCapabilities } from "./live-types";

type Options = { body?: unknown; signal?: AbortSignal };
type Api = <T>(action: string, options?: Options) => Promise<T>;

type Value = {
  mode: "demo" | "live";
  choose: (mode: "demo" | "live") => Promise<void>;
  api: Api;
  capabilities?: LiveCapabilities;
  connecting: boolean;
  connectionError: string;
  calls: LiveCall[];
  storeCall: (call: LiveCall) => void;
};

const Context = createContext<Value | null>(null);

async function callApi<T>(action: string, headers: HeadersInit, options?: Options): Promise<T> {
  const post = options?.body !== undefined;
  const response = await fetch("/api/live/" + action, {
    method: post ? "POST" : "GET",
    headers: { ...headers, ...(post && { "Content-Type": "application/json" }) },
    credentials: "same-origin", cache: "no-store", signal: options?.signal,
    ...(post && { body: JSON.stringify(options.body) }),
  });
  const result = await response.json().catch(() => undefined);
  if (!response.ok || result === undefined) throw new Error(result?.error ?? `Risposta HTTP ${response.status} non utilizzabile.`);
  return result as T;
}

export function LiveProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<Value["mode"]>("demo");
  const [capabilities, setCapabilities] = useState<LiveCapabilities>();
  const [connectionError, setConnectionError] = useState("");
  const [connecting, setConnecting] = useState(false);
  const [calls, setCalls] = useState<LiveCall[]>([]);
  const activation = useRef<AbortController | null>(null);
  const active = useRef<{ csrf: string; abort: AbortController } | null>(null);
  const closing = useRef(false);

  const api: Api = useCallback(async <T,>(action: string, options?: Options) => {
    const session = active.current;
    if (!capabilities || mode !== "live" || session?.csrf !== capabilities.csrf) {
      throw new DOMException("Sessione live terminata.", "AbortError");
    }
    const signal = options?.signal
      ? AbortSignal.any([session.abort.signal, options.signal])
      : session.abort.signal;
    const result = await callApi<T>(action, { "X-Aegis-CSRF": session.csrf }, { ...options, signal });
    signal.throwIfAborted();
    return result;
  }, [capabilities, mode]);

  async function choose(next: Value["mode"]) {
    if (closing.current) return;
    if (next === "demo") {
      activation.current?.abort();
      activation.current = null;
      const previous = active.current;
      active.current = null;
      previous?.abort.abort();
      setMode("demo");
      setCapabilities(undefined);
      setCalls([]);
      setConnectionError("");
      setConnecting(Boolean(previous));
      if (!previous) return;
      closing.current = true;
      try {
        await callApi("deactivate", { "X-Aegis-CSRF": previous.csrf },
          { body: {}, signal: AbortSignal.timeout(3000) });
      } catch {
        // The local view and its pending requests have already been closed.
      } finally {
        closing.current = false;
        setConnecting(false);
      }
      return;
    }
    if (activation.current || active.current) return;
    const controller = new AbortController();
    activation.current = controller;
    setMode("live");
    setConnecting(true);
    setConnectionError("");
    try {
      const value = await callApi<LiveCapabilities>("session", { "X-Aegis-Intent": "activate-live" },
        { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(7000)]) });
      if (activation.current !== controller) return;
      active.current = { csrf: value.csrf, abort: new AbortController() };
      setCapabilities(value);
    } catch (error) {
      if (activation.current === controller) {
        setConnectionError(error instanceof Error ? error.message : "Impossibile attivare la sessione live.");
      }
    } finally {
      if (activation.current === controller) {
        activation.current = null;
        setConnecting(false);
      }
    }
  }

  return <Context.Provider value={{
    mode, choose, api, connecting, connectionError, capabilities, calls,
    storeCall: (value) => { if (capabilities && active.current?.csrf === capabilities.csrf) setCalls((items) => [value, ...items].slice(0, 40)); },
  }}>{children}</Context.Provider>;
}

export function useLive() {
  const value = useContext(Context);
  if (!value) throw new Error("LiveProvider mancante");
  return value;
}

type State<T> = { data?: T; loading: boolean; error?: string };

export function useRemote<T>(action: string | null) {
  const { api, capabilities } = useLive();
  const [generation, setGeneration] = useState(0);
  const [result, setResult] = useState<State<T>>({ loading: Boolean(action) });
  const current = useRef<AbortController | null>(null);
  useEffect(() => {
    if (!action || !capabilities) return;
    const controller = new AbortController();
    current.current = controller;
    api<T>(action, { signal: controller.signal }).then(
      (data) => { if (!controller.signal.aborted) setResult({ data, loading: false }); },
      (error) => { if (!controller.signal.aborted && error.name !== "AbortError") setResult((old) => ({ data: old.data, loading: false, error: error.message })); },
    );
    return () => { controller.abort(); current.current = null; };
  }, [action, api, capabilities, generation]);

  return {
    ...result,
    refresh: () => {
      if (action) { setResult((old) => ({ data: old.data, loading: true })); setGeneration((value) => value + 1); }
    },
    cancel: () => {
      current.current?.abort();
      setResult((old) => ({ data: old.data, loading: false, error: "Attesa annullata." }));
    },
  };
}

export const liveStamp = (timestamp: string) => {
  const date = new Date(timestamp);
  if (!timestamp || Number.isNaN(date.getTime())) return "n.d.";
  return new Intl.DateTimeFormat("it-IT", { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" }).format(date);
};
