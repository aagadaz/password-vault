"use client";
/**
 * Verrouillage automatique : après N minutes sans interaction, ou si l'onglet
 * reste caché plus de `hiddenMs`, on oublie la clé de vault.
 */
import { useEffect, useRef } from "react";

const ACTIVITY_EVENTS = ["pointerdown", "keydown", "scroll", "touchstart"] as const;

export function useAutoLock(active: boolean, lock: () => void, idleMs = 5 * 60_000, hiddenMs = 60_000) {
  const lockRef = useRef(lock);
  lockRef.current = lock;

  useEffect(() => {
    if (!active) return;
    let idle: ReturnType<typeof setTimeout>;
    let hiddenAt: number | null = null;

    const reset = () => {
      clearTimeout(idle);
      idle = setTimeout(() => lockRef.current(), idleMs);
    };
    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        hiddenAt = Date.now();
      } else if (hiddenAt !== null && Date.now() - hiddenAt > hiddenMs) {
        lockRef.current();
      } else {
        hiddenAt = null;
        reset();
      }
    };

    reset();
    ACTIVITY_EVENTS.forEach((e) => window.addEventListener(e, reset, { passive: true }));
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearTimeout(idle);
      ACTIVITY_EVENTS.forEach((e) => window.removeEventListener(e, reset));
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [active, idleMs, hiddenMs]);
}
