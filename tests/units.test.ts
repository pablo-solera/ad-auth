import { describe, expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bindFailureReason, infrastructureError, serviceAccountError } from "../src/ad-errors.js";
import { createMemoryAttemptStore } from "../src/attempts.js";
import { loadAdConfigFromEnv, resolveAdConfig } from "../src/config.js";
import { AdConfigError, AdTlsError, AdUnavailableError } from "../src/errors.js";
import { escapeLdapFilter } from "../src/escape.js";
import { failureMessage } from "../src/failure.js";
import { loadTestAccounts } from "../src/test-accounts.js";
import { adMessage, baseConfig, FakeBindError } from "./fake-directory.js";

const PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

describe("escapeLdapFilter", () => {
  test("escapes the characters that change a filter", () => {
    expect(escapeLdapFilter("user*(test)\\\0@example.com")).toBe("user\\2a\\28test\\29\\5c\\00@example.com");
    expect(escapeLdapFilter("employee@example.com")).toBe("employee@example.com");
  });
});

describe("AD error classification", () => {
  test.each([["52e", "invalid_credentials"], ["525", "invalid_credentials"], ["532", "password_expired"], ["533", "disabled"], ["701", "account_expired"], ["773", "must_change_password"], ["775", "locked"], ["530", "logon_restricted"], ["531", "logon_restricted"]])("data %s", (code, reason) => {
    expect(bindFailureReason(new FakeBindError(adMessage(code)))).toBe(reason as never);
  });

  test("a bind refusal without a code is invalid credentials; a code in uppercase is understood", () => {
    expect(bindFailureReason(new FakeBindError("Invalid credentials during a bind operation."))).toBe("invalid_credentials");
    expect(bindFailureReason(new FakeBindError(adMessage("52E"), "Error"))).toBe("invalid_credentials");
  });

  test("a connection error is not a refusal", () => {
    expect(bindFailureReason(Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }))).toBeNull();
    expect(bindFailureReason(new Error("Timeout occurred"))).toBeNull();
  });

  test("certificate problems are told apart from an unreachable directory", () => {
    for (const code of ["UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "CERT_HAS_EXPIRED", "ERR_TLS_CERT_ALTNAME_INVALID", "DEPTH_ZERO_SELF_SIGNED_CERT"]) {
      expect(infrastructureError(Object.assign(new Error("x"), { code }))).toBeInstanceOf(AdTlsError);
    }
    expect(infrastructureError(new Error("self-signed certificate"))).toBeInstanceOf(AdTlsError);
    expect(infrastructureError(Object.assign(new Error("connect ETIMEDOUT"), { code: "ETIMEDOUT" }))).toBeInstanceOf(AdUnavailableError);
  });

  test("a service account refusal is a configuration error", () => {
    expect(serviceAccountError(new FakeBindError(adMessage("52e")))).toBeInstanceOf(AdConfigError);
    expect(serviceAccountError(new Error("socket hang up"))).toBeInstanceOf(AdUnavailableError);
  });
});

describe("failureMessage", () => {
  test("says what happened in detailed mode and hides it in generic mode", () => {
    expect(failureMessage("password_expired")).toContain("caducado");
    expect(failureMessage("password_expired", "generic")).toBe(failureMessage("invalid_credentials"));
    expect(failureMessage("rate_limited", "generic")).toContain("Demasiados intentos");
    expect(failureMessage("invalid_input", "generic")).toContain("válidos");
  });
});

describe("resolveAdConfig", () => {
  test("ldaps needs nothing else, and the host is kept for the certificate check", () => {
    expect(resolveAdConfig(baseConfig)).toMatchObject({ tls: "ldaps", host: "dc.example.com", timeoutMs: 8000, caCertificates: [] });
  });

  test("plain ldap:// is refused unless it is StartTLS or explicitly allowed", () => {
    const plain = { ...baseConfig, url: "ldap://dc.example.com:389" };
    expect(() => resolveAdConfig(plain)).toThrow(AdConfigError);
    expect(resolveAdConfig({ ...plain, startTls: true }).tls).toBe("starttls");
    expect(resolveAdConfig({ ...plain, allowInsecure: true }).tls).toBe("none");
  });

  test.each([
    [{ url: "http://dc.example.com" }],
    [{ url: "not a url" }],
    [{ url: "ldaps://dc.example.com", startTls: true }],
    [{ serviceAccountPassword: " " }],
    [{ baseSearchGroup: "" }],
    [{ timeoutMs: 0 }],
  ])("rejects invalid settings %#", (override) => {
    expect(() => resolveAdConfig({ ...baseConfig, ...override })).toThrow(AdConfigError);
  });
});

describe("loadAdConfigFromEnv", () => {
  const env = { INTEGRATION_LDAP_URL: "ldaps://dc.example.com:3269", INTEGRATION_LDAP_ACCESSACCOUNT_UPN: "svc@example.com", INTEGRATION_LDAP_ACCESSACCOUNT_PWD: "pw", INTEGRATION_LDAP_USER_BASESEARCHGROUP: "DC=example,DC=com" };

  test("reads the variables the apps already use", () => {
    expect(loadAdConfigFromEnv(env)).toMatchObject({ url: env.INTEGRATION_LDAP_URL, serviceAccountUpn: "svc@example.com", baseSearchGroup: "DC=example,DC=com", startTls: false, allowInsecure: false, caCertificates: [] });
  });

  test("names the missing variable", () => {
    expect(() => loadAdConfigFromEnv({ ...env, INTEGRATION_LDAP_ACCESSACCOUNT_PWD: "" })).toThrow("INTEGRATION_LDAP_ACCESSACCOUNT_PWD");
  });

  test("reads the CA from a file or inline, and the optional settings", () => {
    const file = join(mkdtempSync(join(tmpdir(), "ad-auth-")), "ca.pem");
    writeFileSync(file, PEM);
    const config = loadAdConfigFromEnv({ ...env, INTEGRATION_LDAP_CA_FILE: file, INTEGRATION_LDAP_CA_PEM: PEM.replace(/\n/g, "\\n"), INTEGRATION_LDAP_ALLOWED_GROUP_DN: " CN=G ", INTEGRATION_LDAP_TIMEOUT_MS: "3000" });
    expect(config.caCertificates).toEqual([PEM, PEM]);
    expect(config).toMatchObject({ allowedGroupDn: "CN=G", timeoutMs: 3000 });
  });

  test("refuses a missing CA file and a CA that is not a certificate", () => {
    expect(() => loadAdConfigFromEnv({ ...env, INTEGRATION_LDAP_CA_FILE: join(tmpdir(), "does-not-exist.pem") })).toThrow(AdConfigError);
    expect(() => loadAdConfigFromEnv({ ...env, INTEGRATION_LDAP_CA_PEM: "hello" })).toThrow("PEM");
  });
});

describe("loadTestAccounts", () => {
  const definitions = [{ variable: "TEST_ACCOUNT_ADMIN", role: "admin" }, { variable: "TEST_ACCOUNT_EMPLOYEE", role: "employee" }] as const;
  const env = { TEST_ACCOUNTS_ENABLED: "true", TEST_ACCOUNTS_PASSWORD: "pw-1", TEST_ACCOUNT_ADMIN: "1:Admin@Test.local", TEST_ACCOUNT_EMPLOYEE: "2:emp@test.local" };

  test("is off unless it is switched on", () => {
    expect(loadTestAccounts(definitions, {})).toBeNull();
    expect(loadTestAccounts(definitions, { ...env, TEST_ACCOUNTS_ENABLED: "yes" })).toBeNull();
  });

  test("finds accounts by email and by employee id, and checks the password", () => {
    const set = loadTestAccounts(definitions, env)!;
    expect(set.findByEmail(" ADMIN@test.local ")).toEqual({ email: "admin@test.local", empId: 1, role: "admin" });
    expect(set.findByEmpId(2)?.role).toBe("employee");
    expect(set.findByEmpId(null)).toBeNull();
    expect([...set.empIds]).toEqual([1, 2]);
    expect(set.verifyPassword("pw-1")).toBe(true);
    expect(set.verifyPassword("pw-2")).toBe(false);
    expect(set.verifyPassword("")).toBe(false);
  });

  test.each([
    [{ TEST_ACCOUNT_ADMIN: "x" }],
    [{ TEST_ACCOUNT_ADMIN: "0:a@test.local" }],
    [{ TEST_ACCOUNT_ADMIN: "2:a@test.local" }],
    [{ TEST_ACCOUNT_EMPLOYEE: "3:Admin@test.local" }],
    [{ TEST_ACCOUNT_EMPLOYEE: undefined }],
    [{ TEST_ACCOUNTS_PASSWORD: "" }],
  ])("refuses bad configuration %#", (override) => {
    expect(() => loadTestAccounts(definitions, { ...env, ...override })).toThrow(AdConfigError);
  });
});

describe("memory attempt store", () => {
  test("counts in a window that ends, and clears", () => {
    const store = createMemoryAttemptStore();
    store.fail("k", 1000, 0);
    store.fail("k", 1000, 100);
    expect(store.peek("k", 200)).toEqual({ count: 2, resetInMs: 800 });
    expect(store.peek("k", 1000)).toEqual({ count: 0, resetInMs: 0 });
    store.fail("k", 1000, 1001);
    expect(store.peek("k", 1002).count).toBe(1);
    store.clear("k");
    expect(store.peek("k", 1002).count).toBe(0);
  });

  test("does not grow without bound", () => {
    const store = createMemoryAttemptStore();
    for (let index = 0; index < 12_000; index++) store.fail(`k${index}`, 60_000, 0);
    expect(store.peek("k11999", 1).count).toBe(1);
    expect(store.peek("k0", 1).count).toBe(0);
  });
});
