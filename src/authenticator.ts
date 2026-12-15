import { bindFailureReason, infrastructureError, serviceAccountError } from "./ad-errors.js";
import { DEFAULT_ATTEMPT_LIMITS, createMemoryAttemptStore, type AttemptLimits, type AttemptStore } from "./attempts.js";
import { resolveAdConfig, type AdConfig, type ResolvedAdConfig, type TlsMode } from "./config.js";
import { ldaptsConnection, openConnection, type ConnectionFactory, type DirectoryConnection, type SearchEntry } from "./directory.js";
import { AdAuthError, AdConfigError, type AdErrorKind } from "./errors.js";
import { escapeLdapFilter } from "./escape.js";
import { failureMessage, type FailureReason, type MessageMode } from "./failure.js";
import type { TestAccountSet } from "./test-accounts.js";

export type AuthUser<Role extends string = string> =
  | { source: "ad"; dn: string; email: string; name: string; groups?: string[] }
  | { source: "test-account"; email: string; name: string; empId: number; role: Role };

export type AuthResult<Role extends string = string> =
  | { ok: true; user: AuthUser<Role> }
  | { ok: false; reason: FailureReason; message: string; retryAfterSeconds?: number };

export type AuthEvent = {
  type: "success" | "failure" | "blocked" | "error";
  email: string;
  ip?: string;
  source?: "ad" | "test-account";
  reason?: FailureReason;
  /** Extra context for the log, for example `ambiguous_match`. Never contains a password. */
  detail?: string;
  error?: AdAuthError;
  durationMs: number;
};

export type AdAuthenticatorOptions<Role extends string = string> = {
  /** The settings, or a function that reads them on first use (so importing the module needs no environment, for example during a build). */
  config: AdConfig | (() => AdConfig);
  testAccounts?: TestAccountSet<Role> | null | (() => TestAccountSet<Role> | null);
  /** Limits on failed attempts; `false` turns them off. */
  limits?: Partial<AttemptLimits> | false;
  attemptStore?: AttemptStore;
  /** Every answer takes at least this long, so the time does not tell whether the user exists. Default 700 ms. */
  minResponseMs?: number;
  /** `detailed` (default) says when an account is locked, expired or disabled; `generic` always says the credentials are wrong. */
  messages?: MessageMode;
  /** Return the DNs of the groups the user belongs to. */
  includeGroups?: boolean;
  onEvent?(event: AuthEvent): void;
  /** Called once, when the settings leave a password travelling unencrypted. */
  onWarning?(message: string): void;
  connect?: ConnectionFactory;
  now?(): number;
};

export type ConnectionCheck =
  | { ok: true; tls: TlsMode; durationMs: number }
  | { ok: false; kind: AdErrorKind; error: AdAuthError; durationMs: number };

const MAX_EMAIL_LENGTH = 254;
const MAX_PASSWORD_LENGTH = 256;
const DEFAULT_MIN_RESPONSE_MS = 700;

const entryValue = (value: unknown): string => {
  if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : "";
  return value == null ? "" : String(value);
};
const entryValues = (value: unknown): string[] => (Array.isArray(value) ? value.map(String) : value == null || value === "" ? [] : [String(value)]);
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function createAdAuthenticator<Role extends string = string>(options: AdAuthenticatorOptions<Role>) {
  const now = options.now ?? Date.now;
  const connect = options.connect ?? ldaptsConnection;
  const minResponseMs = options.minResponseMs ?? DEFAULT_MIN_RESPONSE_MS;
  const messages = options.messages ?? "detailed";
  const store = options.attemptStore ?? createMemoryAttemptStore();
  const limits: AttemptLimits | null = options.limits === false ? null : { ...DEFAULT_ATTEMPT_LIMITS, ...options.limits };

  let resolved: ResolvedAdConfig | undefined;
  const config = (): ResolvedAdConfig => {
    if (resolved) return resolved;
    const value = resolveAdConfig(typeof options.config === "function" ? options.config() : options.config);
    if (value.tls === "none") options.onWarning?.("LDAP without encryption: user and service account passwords travel in clear text.");
    resolved = value;
    return value;
  };
  const testAccounts = () => (typeof options.testAccounts === "function" ? options.testAccounts() : options.testAccounts ?? null);

  async function findUser(connection: DirectoryConnection, settings: ResolvedAdConfig, email: string): Promise<SearchEntry | "ambiguous" | null> {
    const escaped = escapeLdapFilter(email);
    // Disabled accounts stay in the search on purpose: the bind then says they are disabled (only when the password was right).
    const group = settings.allowedGroupDn ? `(memberOf:1.2.840.113556.1.4.1941:=${escapeLdapFilter(settings.allowedGroupDn)})` : "";
    try {
      const { searchEntries } = await connection.search(settings.baseSearchGroup, {
        scope: "sub",
        filter: `(&(|(mail=${escaped})(userPrincipalName=${escaped}))(objectCategory=person)(objectClass=user)${group})`,
        attributes: ["displayName", "mail", "userPrincipalName", ...(options.includeGroups ? ["memberOf"] : [])],
        sizeLimit: 2,
      });
      if (searchEntries.length === 0) return null;
      return searchEntries.length === 1 ? searchEntries[0] : "ambiguous";
    } catch (error) {
      if ((error as Error)?.name === "SizeLimitExceededError") return "ambiguous";
      throw error;
    }
  }

  const refuse = (reason: FailureReason, extra: { retryAfterSeconds?: number } = {}): AuthResult<Role> => ({ ok: false, reason, message: failureMessage(reason, messages), ...extra });

  async function verify(email: string, password: string, ip: string | undefined, emit: (event: Omit<AuthEvent, "email" | "ip" | "durationMs">) => void): Promise<AuthResult<Role>> {
    if (!email || email.length > MAX_EMAIL_LENGTH || /\s/.test(email) || !email.includes("@") || password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
      emit({ type: "failure", reason: "invalid_input" });
      return refuse("invalid_input");
    }

    const emailKey = `email:${email}`;
    const ipKey = ip ? `ip:${ip}` : null;
    if (limits) {
      const byEmail = await store.peek(emailKey, now());
      const byIp = ipKey ? await store.peek(ipKey, now()) : { count: 0, resetInMs: 0 };
      if (byEmail.count >= limits.maxPerEmail || byIp.count >= limits.maxPerIp) {
        emit({ type: "blocked", reason: "rate_limited" });
        return refuse("rate_limited", { retryAfterSeconds: Math.ceil(Math.max(byEmail.resetInMs, byIp.resetInMs) / 1000) });
      }
    }

    const rejected = async (source: "ad" | "test-account", reason: FailureReason, detail?: string): Promise<AuthResult<Role>> => {
      // Only wrong credentials count: a locked or expired account would otherwise be punished twice.
      if (limits && reason === "invalid_credentials") {
        await store.fail(emailKey, limits.windowMs, now());
        if (ipKey) await store.fail(ipKey, limits.windowMs, now());
      }
      emit({ type: "failure", source, reason, ...(detail ? { detail } : {}) });
      return refuse(reason);
    };
    const accepted = async (source: "ad" | "test-account", user: AuthUser<Role>): Promise<AuthResult<Role>> => {
      await store.clear(emailKey);
      emit({ type: "success", source });
      return { ok: true, user };
    };

    // A test account never reaches the directory: its address is not a real user's.
    const tests = testAccounts();
    const testAccount = tests?.findByEmail(email);
    if (tests && testAccount) {
      if (!tests.verifyPassword(password)) return await rejected("test-account", "invalid_credentials");
      return await accepted("test-account", { source: "test-account", email: testAccount.email, name: testAccount.email.split("@")[0], empId: testAccount.empId, role: testAccount.role });
    }

    const settings = config();
    let finder: DirectoryConnection | undefined;
    let found: SearchEntry | "ambiguous" | null;
    try {
      finder = await openConnection(settings, connect);
      await finder.bind(settings.serviceAccountUpn, settings.serviceAccountPassword).catch((error) => { throw serviceAccountError(error); });
      found = await findUser(finder, settings, email);
    } catch (error) {
      throw error instanceof AdAuthError ? error : infrastructureError(error);
    } finally {
      await finder?.unbind().catch(() => undefined);
    }
    if (found === null) return await rejected("ad", "invalid_credentials", "user_not_found");
    if (found === "ambiguous") return await rejected("ad", "invalid_credentials", "ambiguous_match");

    let session: DirectoryConnection | undefined;
    try {
      session = await openConnection(settings, connect);
      await session.bind(found.dn, password);
    } catch (error) {
      const reason = bindFailureReason(error);
      if (reason) return await rejected("ad", reason, reason === "invalid_credentials" ? "wrong_password" : undefined);
      throw error instanceof AdAuthError ? error : infrastructureError(error);
    } finally {
      await session?.unbind().catch(() => undefined);
    }

    const resolvedEmail = (entryValue(found.mail) || entryValue(found.userPrincipalName) || email).trim().toLowerCase();
    return await accepted("ad", {
      source: "ad",
      dn: String(found.dn),
      email: resolvedEmail,
      name: (entryValue(found.displayName) || resolvedEmail.split("@")[0]).trim(),
      ...(options.includeGroups ? { groups: entryValues(found.memberOf) } : {}),
    });
  }

  return {
    /**
     * Checks an email and password. Returns the user, or why it was refused. Throws `AdUnavailableError`, `AdTlsError` or
     * `AdConfigError` when the problem is the directory or the settings and not the credentials.
     */
    async authenticate(email: string, password: string, context: { ip?: string } = {}): Promise<AuthResult<Role>> {
      const startedAt = now();
      const normalized = String(email ?? "").trim().toLowerCase();
      const emit = (event: Omit<AuthEvent, "email" | "ip" | "durationMs">) => {
        try { options.onEvent?.({ ...event, email: normalized, ...(context.ip ? { ip: context.ip } : {}), durationMs: now() - startedAt }); } catch { /* a logging failure must not fail a login */ }
      };
      let result: AuthResult<Role>;
      try {
        result = await verify(normalized, String(password ?? ""), context.ip, emit);
      } catch (error) {
        const adError = error instanceof AdAuthError ? error : infrastructureError(error);
        emit({ type: "error", error: adError });
        throw adError;
      }
      const remaining = minResponseMs - (now() - startedAt);
      if (remaining > 0) await sleep(remaining);
      return result;
    },

    /** Opens the connection and binds the service account: for a health check or a deployment check. Never throws. */
    async checkConnection(): Promise<ConnectionCheck> {
      const startedAt = now();
      let connection: DirectoryConnection | undefined;
      try {
        const settings = config();
        connection = await openConnection(settings, connect);
        await connection.bind(settings.serviceAccountUpn, settings.serviceAccountPassword).catch((error) => { throw serviceAccountError(error); });
        await connection.search(settings.baseSearchGroup, { scope: "base", filter: "(objectClass=*)", attributes: ["dn"], sizeLimit: 1 }).catch((error) => {
          throw new AdConfigError("La cuenta de servicio no puede buscar en INTEGRATION_LDAP_USER_BASESEARCHGROUP.", error);
        });
        return { ok: true, tls: settings.tls, durationMs: now() - startedAt };
      } catch (error) {
        const adError = error instanceof AdAuthError ? error : infrastructureError(error);
        return { ok: false, kind: adError.kind, error: adError, durationMs: now() - startedAt };
      } finally {
        await connection?.unbind().catch(() => undefined);
      }
    },
  };
}

export type AdAuthenticator<Role extends string = string> = ReturnType<typeof createAdAuthenticator<Role>>;
