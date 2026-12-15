type MaybePromise<T> = T | Promise<T>;

/**
 * Counts failed sign-in attempts per key (an email, an IP) in a time window. Every method may return a promise, so a store
 * backed by Redis or a database can share the count between instances.
 */
export type AttemptStore = {
  /** Failures in the current window, and how long until it ends. */
  peek(key: string, now: number): MaybePromise<{ count: number; resetInMs: number }>;
  /** Records one failure; starts a window if there is none. */
  fail(key: string, windowMs: number, now: number): MaybePromise<void>;
  /** Forgets the failures of a key (a successful sign-in). */
  clear(key: string): MaybePromise<void>;
};

const MAX_KEYS = 10_000;

/** Fixed-window counters in memory. Per process: with several instances the real limit is multiplied. */
export function createMemoryAttemptStore() {
  const windows = new Map<string, { count: number; endsAt: number }>();

  const purge = (now: number) => {
    for (const [key, window] of windows) if (window.endsAt <= now) windows.delete(key);
    // Still full of live windows: drop the oldest so a flood of keys cannot grow the map without bound.
    for (const key of windows.keys()) { if (windows.size < MAX_KEYS) break; windows.delete(key); }
  };

  return {
    peek(key: string, now: number) {
      const window = windows.get(key);
      if (!window || window.endsAt <= now) return { count: 0, resetInMs: 0 };
      return { count: window.count, resetInMs: window.endsAt - now };
    },
    fail(key: string, windowMs: number, now: number) {
      const window = windows.get(key);
      if (window && window.endsAt > now) { window.count += 1; return; }
      if (windows.size >= MAX_KEYS) purge(now);
      windows.set(key, { count: 1, endsAt: now + windowMs });
    },
    clear: (key: string) => { windows.delete(key); },
  } satisfies AttemptStore;
}

export type AttemptLimits = {
  /** Failures per email before the app stops asking the directory. Keep it below the directory's lockout threshold. */
  maxPerEmail: number;
  /** Failures per IP address. Only used when the caller passes the IP of the client. */
  maxPerIp: number;
  windowMs: number;
};

export const DEFAULT_ATTEMPT_LIMITS: AttemptLimits = { maxPerEmail: 5, maxPerIp: 30, windowMs: 15 * 60_000 };
