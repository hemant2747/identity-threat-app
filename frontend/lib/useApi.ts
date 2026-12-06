"use client";
/**
 * lib/useApi.ts - load JSON from the backend in a component, with reload and optional polling.
 *
 * Purpose : one data-loading pattern for every page: start the request in an effect, put the result into
 *           state only when the request finishes (never synchronously inside the effect), ignore answers that
 *           arrive after the component unmounted or the path changed, and keep the last good data visible
 *           while a refresh is running or fails.
 * Outcome : useApi<T>(path, { pollMs, pollWhile, acceptStatus, auth }) -> { data, error, reload }
 *             pollWhile(data) - keep refreshing every pollMs while it returns true (e.g. agents still working)
 * Used by : components/IncidentList.tsx, components/IncidentView.tsx, components/SystemStatus.tsx.
 * Uses    : lib/api.ts.
 */
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "./api"; // backend calls

interface Options<T> {
  pollMs?: number; // refresh interval while pollWhile is true
  pollWhile?: (data: T) => boolean; // decides whether to keep polling
  acceptStatus?: number[]; // non-2xx statuses whose body is still wanted
  auth?: boolean; // false = call without the token
}

export function useApi<T>(path: string, opts: Options<T> = {}) {
  const [data, setData] = useState<T | null>(null); // last good answer
  const [error, setError] = useState<ApiError | Error | null>(null); // last failure (cleared on success)
  const [tick, setTick] = useState(0); // bump to reload
  const { pollMs = 2000, pollWhile, acceptStatus, auth } = opts; // options
  const accept = acceptStatus?.join(","); // stable dependency for the array

  useEffect(() => {
    let alive = true; // false once this request is outdated
    api<T>(path, { auth, acceptStatus: accept ? accept.split(",").map(Number) : undefined })
      .then((d) => {
        if (!alive) return; // outdated answer
        setData(d); // new data
        setError(null); // recovered
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof Error ? e : new Error(String(e))); // keep old data, show the error
      });
    return () => {
      alive = false; // path changed, reload started or component unmounted
    };
  }, [path, tick, auth, accept]);

  const reload = useCallback(() => setTick((t) => t + 1), []); // trigger a new request

  const polling = data !== null && pollWhile ? pollWhile(data) : false; // keep refreshing?
  useEffect(() => {
    if (!polling) return; // nothing to wait for
    const t = setInterval(() => setTick((n) => n + 1), pollMs); // refresh on a timer
    return () => clearInterval(t); // stop when done, hidden or unmounted
  }, [polling, pollMs]);

  return { data, error, reload }; // what components use
}

/** Error text with the request id, for display. */
export function errorText(e: unknown): string {
  return e instanceof ApiError ? `${e.message} (request ${e.requestId})` : e instanceof Error ? e.message : String(e);
}
