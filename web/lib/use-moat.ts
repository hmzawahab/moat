"use client";

import { useEffect, useState } from "react";
import { api, explain } from "@/lib/moat";

export function useMoat<T>(path: string | null, revision = 0, interval = 0) {
  const [result, setResult] = useState<{ path: string; data?: T; error?: string }>();
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    let pending = false;
    async function refresh() {
      if (pending) return;
      pending = true;
      try {
        const data = await api<T>(path!, { signal: controller.signal });
        if (!controller.signal.aborted) setResult({ path: path!, data });
      } catch (error) {
        if (!controller.signal.aborted) {
          setResult(previous => ({ path: path!, data: previous?.path === path ? previous.data : undefined, error: explain(error) }));
        }
      } finally {
        pending = false;
      }
    }
    void refresh();
    const timer = interval ? setInterval(refresh, interval) : undefined;
    return () => { controller.abort(); clearInterval(timer); };
  }, [path, revision, interval]);
  return result?.path === path ? result : undefined;
}
