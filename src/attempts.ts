/** Counts failed sign-in attempts per key (an email, an IP) in a time window. Replace it to share the count between instances. */
export type AttemptStore = {
  /** Failures in the current window, and how long until it ends. */
  peek(key: string, now: number): { count: number; resetInMs: number };
  /** Records one failure; starts a window if there is none. */
  fail(key: string, windowMs: number, now: number): void;
  /** Forgets the failures of a key (a successful sign-in). */
  clear(key: string): void;
};

const MAX_KEYS = 10_000;

/** Fixed-window counters in memory. Per process: with several instances the real limit is multiplied. */
export function createMemoryAttemptStore(): AttemptStore {
  const windows = new Map<string, { count: number; endsAt: number }>();

  const purge = (now: number) => {
    for (const [key, window] of windows) if (window.endsAt <= now) windows.delete(key);
    // Still full of live windows: drop the oldest so a flood of keys cannot grow the map without bound.
    for (const key of windows.keys()) { if (windows.size < MAX_KEYS) break; windows.delete(key); }
  };

  return {
    peek(key, now) {
      const window = windows.get(key);
      if (!window || window.endsAt <= now) return { count: 0, resetInMs: 0 };
      return { count: window.count, resetInMs: window.endsAt - now };
    },
    fail(key, windowMs, now) {
      const window = windows.get(key);
      if (window && window.endsAt > now) { window.count += 1; return; }
      if (windows.size >= MAX_KEYS) purge(now);
      windows.set(key, { count: 1, endsAt: now + windowMs });
    },
    clear: (key) => { windows.delete(key); },
  };
}

export type AttemptLimits = {
  /** Failures per email before the app stops asking the directory. Keep it below the directory's lockout threshold. */
  maxPerEmail: number;
  /** Failures per IP address. Only used when the caller passes the IP of the client. */
  maxPerIp: number;
  windowMs: number;
};

export const DEFAULT_ATTEMPT_LIMITS: AttemptLimits = { maxPerEmail: 5, maxPerIp: 30, windowMs: 15 * 60_000 };
