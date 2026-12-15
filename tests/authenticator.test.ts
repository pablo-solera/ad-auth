import { describe, expect, test } from "bun:test";
import { createAdAuthenticator, AdConfigError, AdTlsError, AdUnavailableError, escapeLdapFilter, loadTestAccounts, type AuthEvent } from "../src/index.js";
import { adMessage, alice, baseConfig, fakeDirectory, FakeBindError, type FakeUser } from "./fake-directory.js";

const setup = (users: FakeUser[] = [alice], extra: Record<string, unknown> = {}) => {
  const directory = fakeDirectory(users);
  const events: AuthEvent[] = [];
  const authenticator = createAdAuthenticator({ config: baseConfig, connect: directory.factory, minResponseMs: 0, onEvent: (event) => events.push(event), ...extra });
  return { directory, events, authenticator };
};

describe("authenticate", () => {
  test("returns the user found in the directory, with the email normalized", async () => {
    const { authenticator, events } = setup();
    const result = await authenticator.authenticate("  Alice@Example.com ", "correct horse");
    expect(result).toEqual({ ok: true, user: { source: "ad", dn: alice.dn, email: "alice@example.com", name: "Alice Smith" } });
    expect(events).toMatchObject([{ type: "success", source: "ad", email: "alice@example.com" }]);
  });

  test("uses the service account to search and the user's own DN to check the password, and closes every connection", async () => {
    const { authenticator, directory } = setup();
    await authenticator.authenticate("alice@example.com", "correct horse");
    expect(directory.calls.binds).toEqual(["svc@example.com", alice.dn]);
    expect(directory.calls.unbinds).toBe(directory.calls.connections);
  });

  test("escapes the email in the search filter", async () => {
    const { authenticator, directory } = setup();
    await authenticator.authenticate("a*)(uid=*))(|(x=*@example.com", "pw");
    expect(directory.calls.searches[0].filter).toContain(escapeLdapFilter("a*)(uid=*))(|(x=*@example.com"));
    expect(directory.calls.searches[0].filter).not.toContain("(uid=*)");
  });

  test("a wrong password and an unknown user get the same answer", async () => {
    const { authenticator } = setup();
    const wrong = await authenticator.authenticate("alice@example.com", "nope");
    const unknown = await authenticator.authenticate("nobody@example.com", "nope");
    expect(wrong).toEqual({ ok: false, reason: "invalid_credentials", message: "Email o contraseña incorrectos." });
    expect(unknown).toEqual(wrong);
  });

  test.each([
    ["532", "password_expired", "caducado"],
    ["773", "must_change_password", "cambiar tu contraseña"],
    ["533", "disabled", "deshabilitada"],
    ["701", "account_expired", "caducado"],
    ["775", "locked", "bloqueada"],
    ["530", "logon_restricted", "permitido"],
    ["531", "logon_restricted", "permitido"],
  ])("AD code %s is reported as %s", async (code, reason, text) => {
    const { authenticator } = setup([{ ...alice, bindError: code }]);
    const result = await authenticator.authenticate("alice@example.com", "correct horse");
    expect(result).toMatchObject({ ok: false, reason });
    expect(result.ok === false && result.message).toContain(text);
  });

  test("generic messages hide the reason but keep it in the result and the event", async () => {
    const { authenticator, events } = setup([{ ...alice, bindError: "775" }], { messages: "generic" });
    const result = await authenticator.authenticate("alice@example.com", "correct horse");
    expect(result).toEqual({ ok: false, reason: "locked", message: "Email o contraseña incorrectos." });
    expect(events[0]).toMatchObject({ type: "failure", reason: "locked" });
  });

  test("an email that matches two users is refused", async () => {
    const { authenticator, events } = setup([alice, { ...alice, dn: "CN=Alice2,DC=example,DC=com" }]);
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: false, reason: "invalid_credentials" });
    expect(events[0].detail).toBe("ambiguous_match");
  });

  test.each([["", "pw"], ["alice@example.com", ""], ["not-an-email", "pw"], ["a b@example.com", "pw"], ["alice@example.com", "x".repeat(257)]])("rejects invalid input (%p) without asking the directory", async (email, password) => {
    const { authenticator, directory } = setup();
    expect(await authenticator.authenticate(email, password)).toMatchObject({ ok: false, reason: "invalid_input" });
    expect(directory.calls.connections).toBe(0);
  });

  test("an empty password never reaches the directory (AD would take it as an anonymous bind)", async () => {
    const { authenticator, directory } = setup();
    await authenticator.authenticate("alice@example.com", "");
    expect(directory.calls.binds).toEqual([]);
  });

  test("filters by group and returns the groups when asked", async () => {
    const { authenticator, directory } = setup([{ ...alice, memberOf: ["CN=Staff,DC=example,DC=com"] }], { includeGroups: true, config: { ...baseConfig, allowedGroupDn: "CN=App Users,DC=example,DC=com" } });
    const result = await authenticator.authenticate("alice@example.com", "correct horse");
    expect(result).toMatchObject({ ok: true, user: { groups: ["CN=Staff,DC=example,DC=com"] } });
    expect(directory.calls.searches[0].filter).toContain("(memberOf:1.2.840.113556.1.4.1941:=CN=App Users,DC=example,DC=com)");
    expect(directory.calls.searches[0].attributes).toContain("memberOf");
  });

  test("a failing event hook never fails the login", async () => {
    const { authenticator } = setup([alice], { onEvent: () => { throw new Error("log down"); } });
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true });
  });

  test("every answer takes at least the minimum time", async () => {
    let now = 0;
    const slept: number[] = [];
    const real = globalThis.setTimeout;
    globalThis.setTimeout = ((fn: () => void, ms: number) => { slept.push(ms); now += ms; return real(fn, 0); }) as typeof setTimeout;
    try {
      const { authenticator } = setup([alice], { minResponseMs: 700, now: () => now });
      await authenticator.authenticate("alice@example.com", "wrong");
      expect(slept).toEqual([700]);
    } finally { globalThis.setTimeout = real; }
  });
});

describe("directory problems", () => {
  test("an unreachable directory throws AdUnavailableError, not a wrong-password answer", async () => {
    const { authenticator, directory, events } = setup();
    directory.failWith = Object.assign(new Error("connect ECONNREFUSED 10.0.0.1:636"), { code: "ECONNREFUSED" });
    await expect(authenticator.authenticate("alice@example.com", "correct horse")).rejects.toBeInstanceOf(AdUnavailableError);
    expect(events[0]).toMatchObject({ type: "error" });
  });

  test("an untrusted certificate throws AdTlsError", async () => {
    const { authenticator, directory } = setup();
    directory.failWith = Object.assign(new Error("unable to get local issuer certificate"), { code: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" });
    await expect(authenticator.authenticate("alice@example.com", "correct horse")).rejects.toBeInstanceOf(AdTlsError);
  });

  test("a rejected service account is a configuration error, and no user is blamed", async () => {
    const directory = fakeDirectory([alice]);
    const authenticator = createAdAuthenticator({ config: { ...baseConfig, serviceAccountPassword: "stale" }, connect: directory.factory, minResponseMs: 0 });
    await expect(authenticator.authenticate("alice@example.com", "correct horse")).rejects.toBeInstanceOf(AdConfigError);
  });

  test("a directory failure is not counted as a failed attempt", async () => {
    const { authenticator, directory } = setup([alice], { limits: { maxPerEmail: 1 } });
    directory.failWith = new FakeBindError("socket hang up", "Error");
    await expect(authenticator.authenticate("alice@example.com", "x")).rejects.toBeInstanceOf(AdUnavailableError);
    directory.failWith = undefined;
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true });
  });

  test("settings are read on first use, so importing needs no environment", async () => {
    let reads = 0;
    const directory = fakeDirectory([alice]);
    const authenticator = createAdAuthenticator({ config: () => { reads += 1; return baseConfig; }, connect: directory.factory, minResponseMs: 0 });
    expect(reads).toBe(0);
    await authenticator.authenticate("alice@example.com", "correct horse");
    await authenticator.authenticate("alice@example.com", "correct horse");
    expect(reads).toBe(1);
  });

  test("StartTLS is negotiated before any password is sent", async () => {
    const directory = fakeDirectory([alice]);
    const authenticator = createAdAuthenticator({ config: { ...baseConfig, url: "ldap://dc.example.com:389", startTls: true }, connect: directory.factory, minResponseMs: 0 });
    await authenticator.authenticate("alice@example.com", "correct horse");
    expect(directory.calls.startTls).toBe(2);
  });

  test("plain ldap:// needs an explicit opt-in and warns once", async () => {
    const directory = fakeDirectory([alice]);
    const insecure = { ...baseConfig, url: "ldap://dc.example.com:389" };
    await expect(createAdAuthenticator({ config: insecure, connect: directory.factory, minResponseMs: 0 }).authenticate("alice@example.com", "x")).rejects.toBeInstanceOf(AdConfigError);
    const warnings: string[] = [];
    const authenticator = createAdAuthenticator({ config: { ...insecure, allowInsecure: true }, connect: directory.factory, minResponseMs: 0, onWarning: (message) => warnings.push(message) });
    await authenticator.authenticate("alice@example.com", "correct horse");
    await authenticator.authenticate("alice@example.com", "correct horse");
    expect(warnings).toHaveLength(1);
  });
});

describe("attempt limits", () => {
  test("blocks after the maximum failures without asking the directory again, and a success clears the count", async () => {
    let now = 1_000;
    const { authenticator, directory } = setup([alice], { limits: { maxPerEmail: 3, windowMs: 60_000 }, now: () => now });
    for (let attempt = 0; attempt < 3; attempt++) await authenticator.authenticate("alice@example.com", "wrong");
    const before = directory.calls.connections;
    const blocked = await authenticator.authenticate("alice@example.com", "correct horse");
    expect(blocked).toMatchObject({ ok: false, reason: "rate_limited", retryAfterSeconds: 60 });
    expect(directory.calls.connections).toBe(before);

    now += 60_001;
    expect(await authenticator.authenticate("alice@example.com", "wrong")).toMatchObject({ reason: "invalid_credentials" });
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true });
    for (let attempt = 0; attempt < 2; attempt++) await authenticator.authenticate("alice@example.com", "wrong");
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true });
  });

  test("the default stays below the directory's lockout threshold of 6", async () => {
    const { authenticator } = setup();
    for (let attempt = 0; attempt < 5; attempt++) await authenticator.authenticate("alice@example.com", "wrong");
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ reason: "rate_limited" });
  });

  test("limits by IP across different emails, only when the IP is given", async () => {
    const { authenticator } = setup([alice], { limits: { maxPerIp: 2 } });
    await authenticator.authenticate("a@example.com", "x", { ip: "10.0.0.9" });
    await authenticator.authenticate("b@example.com", "x", { ip: "10.0.0.9" });
    expect(await authenticator.authenticate("alice@example.com", "correct horse", { ip: "10.0.0.9" })).toMatchObject({ reason: "rate_limited" });
    expect(await authenticator.authenticate("alice@example.com", "correct horse", { ip: "10.0.0.10" })).toMatchObject({ ok: true });
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true });
  });

  test("a locked account is not counted twice", async () => {
    const { authenticator } = setup([{ ...alice, bindError: "775" }], { limits: { maxPerEmail: 1 } });
    for (let attempt = 0; attempt < 3; attempt++) expect(await authenticator.authenticate("alice@example.com", "x")).toMatchObject({ reason: "locked" });
  });

  test("a store backed by a database (asynchronous) is awaited and shared by two authenticators", async () => {
    const rows = new Map<string, { count: number; endsAt: number }>();
    const delay = () => new Promise<void>((resolve) => setTimeout(resolve, 1));
    const attemptStore = {
      async peek(key: string, at: number) { await delay(); const row = rows.get(key); return row && row.endsAt > at ? { count: row.count, resetInMs: row.endsAt - at } : { count: 0, resetInMs: 0 }; },
      async fail(key: string, windowMs: number, at: number) { await delay(); const row = rows.get(key); rows.set(key, row && row.endsAt > at ? { ...row, count: row.count + 1 } : { count: 1, endsAt: at + windowMs }); },
      async clear(key: string) { await delay(); rows.delete(key); },
    };
    const first = setup([alice], { attemptStore, limits: { maxPerEmail: 2 } }).authenticator;
    const second = setup([alice], { attemptStore, limits: { maxPerEmail: 2 } }).authenticator;
    await first.authenticate("alice@example.com", "wrong");
    await second.authenticate("alice@example.com", "wrong");
    expect(await first.authenticate("alice@example.com", "correct horse")).toMatchObject({ reason: "rate_limited" });
    expect(await second.authenticate("alice@example.com", "correct horse")).toMatchObject({ reason: "rate_limited" });
  });

  test("limits can be turned off", async () => {
    const { authenticator } = setup([alice], { limits: false });
    for (let attempt = 0; attempt < 20; attempt++) await authenticator.authenticate("alice@example.com", "wrong");
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true });
  });
});

describe("test accounts", () => {
  const env = { TEST_ACCOUNTS_ENABLED: "true", TEST_ACCOUNTS_PASSWORD: "shared-test-password", TEST_ACCOUNT_ADMIN: "9001:admin@test.local", TEST_ACCOUNT_EMPLOYEE: "9002:emp@test.local" };
  const testAccounts = () => loadTestAccounts([{ variable: "TEST_ACCOUNT_ADMIN", role: "admin" }, { variable: "TEST_ACCOUNT_EMPLOYEE", role: "employee" }] as const, env);

  test("sign in with the shared password and never touch the directory", async () => {
    const { authenticator, directory, events } = setup([alice], { testAccounts: testAccounts() });
    const result = await authenticator.authenticate("Admin@test.local", "shared-test-password");
    expect(result).toEqual({ ok: true, user: { source: "test-account", email: "admin@test.local", name: "admin", empId: 9001, role: "admin" } });
    expect(directory.calls.connections).toBe(0);
    expect(events[0]).toMatchObject({ type: "success", source: "test-account" });
  });

  test("a wrong shared password is refused, and the directory is not asked either", async () => {
    const { authenticator, directory } = setup([alice], { testAccounts: testAccounts() });
    expect(await authenticator.authenticate("admin@test.local", "nope")).toMatchObject({ ok: false, reason: "invalid_credentials" });
    expect(directory.calls.connections).toBe(0);
  });

  test("do not affect real users, and are off without the switch", async () => {
    const { authenticator } = setup([alice], { testAccounts: testAccounts() });
    expect(await authenticator.authenticate("alice@example.com", "correct horse")).toMatchObject({ ok: true, user: { source: "ad" } });
    expect(loadTestAccounts([{ variable: "TEST_ACCOUNT_ADMIN", role: "admin" }], { ...env, TEST_ACCOUNTS_ENABLED: "false" })).toBeNull();
  });

  test("are read when used when given as a function", async () => {
    let enabled = false;
    const { authenticator } = setup([alice], { testAccounts: () => (enabled ? testAccounts() : null) });
    expect(await authenticator.authenticate("admin@test.local", "shared-test-password")).toMatchObject({ ok: false });
    enabled = true;
    expect(await authenticator.authenticate("admin@test.local", "shared-test-password")).toMatchObject({ ok: true });
  });
});

describe("checkConnection", () => {
  test("reports ok with the encryption in use", async () => {
    const { authenticator } = setup();
    expect(await authenticator.checkConnection()).toMatchObject({ ok: true, tls: "ldaps" });
  });

  test.each([
    [Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }), "unavailable"],
    [Object.assign(new Error("self-signed certificate in certificate chain"), { code: "SELF_SIGNED_CERT_IN_CHAIN" }), "tls"],
  ])("reports the kind of failure without throwing (%#)", async (failure, kind) => {
    const { authenticator, directory } = setup();
    directory.failWith = failure;
    expect(await authenticator.checkConnection()).toMatchObject({ ok: false, kind });
  });

  test("a rejected service account is reported as a configuration problem", async () => {
    const directory = fakeDirectory([alice]);
    const authenticator = createAdAuthenticator({ config: { ...baseConfig, serviceAccountPassword: "stale" }, connect: directory.factory });
    expect(await authenticator.checkConnection()).toMatchObject({ ok: false, kind: "config" });
    expect(adMessage("52e")).toContain("52e");
  });
});
