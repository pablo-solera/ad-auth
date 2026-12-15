# @pablosla/ad-auth

Sign users in against Active Directory over LDAP, once, for every app.

An app calls `authenticate(email, password)` and gets the user, or the reason the login was refused. The library finds the user with a
service account, checks the password with the user's own bind, and takes care of what each app used to get slightly different: encryption
and certificates, the many ways AD says no, limits on failed attempts, the response time, and test accounts.

- [Quick start](#quick-start)
- [How a login works](#how-a-login-works)
- [Settings](#settings) · [Environment variables](#environment-variables) · [Encryption and certificates](#encryption-and-certificates)
- [`createAdAuthenticator` options](#createadauthenticator-options)
- [`authenticate()`](#authenticate) · [Failure reasons](#failure-reasons) · [Errors that are thrown](#errors-that-are-thrown)
- [Attempt limits](#attempt-limits) · [Response time](#response-time)
- [Test accounts](#test-accounts)
- [Events and logging](#events-and-logging)
- [Groups](#groups)
- [`checkConnection()`](#checkconnection) · [Checking the real directory](#checking-the-real-directory)
- [Other exports](#other-exports)
- [Using it in Next.js](#using-it-in-nextjs) · [Deploying](#deploying) · [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes) · [Development](#development)

## Quick start

```ts
import { createAdAuthenticator, loadAdConfigFromEnv, loadTestAccounts, AdAuthError } from "@pablosla/ad-auth";

const auth = createAdAuthenticator({
  config: () => loadAdConfigFromEnv(),            // read on first use: importing needs no environment
  testAccounts: () => loadTestAccounts([          // optional
    { variable: "TEST_ACCOUNT_ADMIN", role: "admin" },
    { variable: "TEST_ACCOUNT_EMPLOYEE", role: "employee" },
  ]),
  onEvent: (event) => logger.info("login", event), // optional; never contains a password
});

try {
  const result = await auth.authenticate(email, password, { ip: clientIp });
  if (!result.ok) return { error: result.message };  // result.reason says why
  // result.user is { source: "ad", dn, email, name } or { source: "test-account", email, name, empId, role }
} catch (error) {
  if (error instanceof AdAuthError) { /* the directory or the settings, not the user: show "service unavailable" */ }
  throw error;
}
```

## How a login works

`authenticate(email, password, { ip })` does, in this order:

1. **Normalizes and validates the input.** The email is trimmed and lower-cased. It must be at most 254 characters, contain `@` and no
   whitespace; the password must be 1 to 256 characters. Otherwise the answer is `invalid_input` and the directory is not contacted.
   An empty password is never sent to AD, which would take it for an anonymous bind and accept it.
2. **Checks the attempt limits** for the email and the IP. If either is over its limit the answer is `rate_limited` and the directory is
   not contacted.
3. **Test accounts.** If the email belongs to a test account, only the shared test password is checked and the directory is never asked.
4. **Searches the user** with the service account (a bind with its UPN, then a search under `baseSearchGroup`). No match, or more than one
   match, is `invalid_credentials`.
5. **Checks the password** by binding with the user's own DN. AD's reply tells whether the password was wrong or the account is locked,
   expired, disabled and so on.
6. **Waits** until `minResponseMs` have passed since the start, and answers.

Every connection that is opened is closed, also when something fails.

## Settings

`AdConfig` (what `config` takes, or what `loadAdConfigFromEnv()` returns):

| Field | Type | Required | Default | Meaning |
|---|---|---|---|---|
| `url` | `string` | yes | | `ldaps://host:port`, or `ldap://host:port` together with `startTls` or `allowInsecure`. |
| `serviceAccountUpn` | `string` | yes | | The service account that searches for users, as `user@domain`. Its full DN is refused by AD with error `52e`; the UPN works. |
| `serviceAccountPassword` | `string` | yes | | Its password. |
| `baseSearchGroup` | `string` | yes | | Where users are searched, for example `DC=example,DC=com`. |
| `allowedGroupDn` | `string` | no | none | Only members of this group can sign in, nested groups included. |
| `startTls` | `boolean` | no | `false` | Upgrade a plain `ldap://` connection with StartTLS before sending any password. |
| `allowInsecure` | `boolean` | no | `false` | Accept `ldap://` with no encryption at all. Passwords travel in clear text. |
| `caCertificates` | `string[]` | no | `[]` | PEM certificates that sign the server's: the company root CA when it is not in the system store. |
| `timeoutMs` | `number` | no | `8000` | Connect and operation timeout, a positive integer. |

`resolveAdConfig(config)` validates it and fills in the defaults. The authenticator calls it for you on first use, and throws
`AdConfigError` with a clear message when:

- the URL is invalid, has no host, or is not `ldap:` or `ldaps:`;
- the URL is plain `ldap://` and neither `startTls` nor `allowInsecure` is set;
- `startTls` is set on an `ldaps://` URL (it is already encrypted);
- a required field is empty, or `timeoutMs` is not a positive integer.

Choosing the port: `3269` is the global catalog over TLS and finds users of **every domain of the forest**; `636` serves one domain only (a
search above that domain fails with a referral error). The plain equivalents are `3268` and `389`.

## Environment variables

`loadAdConfigFromEnv(env = process.env)` reads these. The first four are the ones the apps already used.

| Variable | Maps to | Notes |
|---|---|---|
| `INTEGRATION_LDAP_URL` | `url` | Required. |
| `INTEGRATION_LDAP_ACCESSACCOUNT_UPN` | `serviceAccountUpn` | Required. |
| `INTEGRATION_LDAP_ACCESSACCOUNT_PWD` | `serviceAccountPassword` | Required. |
| `INTEGRATION_LDAP_USER_BASESEARCHGROUP` | `baseSearchGroup` | Required. |
| `INTEGRATION_LDAP_ALLOWED_GROUP_DN` | `allowedGroupDn` | Optional. Empty means no restriction. |
| `INTEGRATION_LDAP_CA_FILE` | `caCertificates` | Path to a PEM file (one or several certificates). An unreadable file is an `AdConfigError`. |
| `INTEGRATION_LDAP_CA_PEM` | `caCertificates` | The PEM itself, with `\n` for the line breaks, so it fits on one line of an `.env` file. Can be combined with the file. |
| `INTEGRATION_LDAP_STARTTLS` | `startTls` | `true` (any case) turns it on. |
| `INTEGRATION_LDAP_ALLOW_INSECURE` | `allowInsecure` | `true` turns it on. |
| `INTEGRATION_LDAP_TIMEOUT_MS` | `timeoutMs` | Milliseconds. |

A missing required variable is an `AdConfigError` that names it. A CA value that does not contain a `BEGIN CERTIFICATE` is refused.

## Encryption and certificates

| URL | Settings | Result |
|---|---|---|
| `ldaps://host:3269` | none | TLS from the first byte. **Recommended.** |
| `ldap://host:3268` | `startTls: true` | Plain connection upgraded with StartTLS before the bind. |
| `ldap://host:3268` | `allowInsecure: true` | No encryption. The service account password and every user's password travel in clear text. `onWarning` is called once. |
| `ldap://host:3268` | none | Refused with an `AdConfigError`. |

The server certificate is **always verified**: its chain, its expiry and that it is issued for the host in the URL. There is no option
to switch that off; give the library the CA instead. When `caCertificates` is set it replaces the system trust store for these
connections, so include every root you need.

A company CA that is not in the system store is the usual case. Get its root certificate (here it is published in the directory itself,
under `CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration`), check its SHA-256 fingerprint with the PKI team, and pass it with
`INTEGRATION_LDAP_CA_FILE` or `INTEGRATION_LDAP_CA_PEM`.

| Problem | What you get |
|---|---|
| The CA is not trusted, the certificate expired, or its name does not match the host | `AdTlsError` |
| Connection refused, timed out or dropped | `AdUnavailableError` |

## `createAdAuthenticator` options

```ts
createAdAuthenticator<Role extends string = string>(options): AdAuthenticator<Role>
```

| Option | Type | Default | Meaning |
|---|---|---|---|
| `config` | `AdConfig \| () => AdConfig` | required | The settings. Pass a function to read them on first use; then importing the module needs no environment, for example during `next build`. Validated once and kept. |
| `testAccounts` | `TestAccountSet \| null \| () => TestAccountSet \| null` | none | See [Test accounts](#test-accounts). A function is called on every login, so the switch can change without a restart. |
| `limits` | `Partial<AttemptLimits> \| false` | `{ maxPerEmail: 5, maxPerIp: 30, windowMs: 900000 }` | See [Attempt limits](#attempt-limits). `false` turns the limits off. |
| `attemptStore` | `AttemptStore` | in memory | Where failed attempts are counted. Replace it to share the count between instances. |
| `minResponseMs` | `number` | `700` | Minimum time of every answer. `0` turns it off. See [Response time](#response-time). |
| `messages` | `"detailed" \| "generic"` | `"detailed"` | Whether `result.message` says when an account is locked, expired or disabled. See [Failure reasons](#failure-reasons). |
| `includeGroups` | `boolean` | `false` | Add the user's group DNs to the result. See [Groups](#groups). |
| `onEvent` | `(event: AuthEvent) => void` | none | Called for every login, successful or not. A throwing hook never fails the login. See [Events](#events-and-logging). |
| `onWarning` | `(message: string) => void` | none | Called once, when the settings leave passwords unencrypted. |
| `connect` | `ConnectionFactory` | `ldapts` | Replaces the LDAP client. For tests. |
| `now` | `() => number` | `Date.now` | The clock the limits and the response time use. For tests. |

The `Role` type parameter is the type of the `role` of your test accounts, for example `"admin" | "coordinator" | "employee"`.

## `authenticate()`

```ts
authenticate(email: string, password: string, context?: { ip?: string }): Promise<AuthResult<Role>>
```

`context.ip` is the address of the client. Pass it only when you trust where it comes from (behind a reverse proxy, the socket address is
the proxy's). Without it, only the per-email limit applies.

```ts
type AuthResult<Role> =
  | { ok: true; user: AuthUser<Role> }
  | { ok: false; reason: FailureReason; message: string; retryAfterSeconds?: number };

type AuthUser<Role> =
  | { source: "ad"; dn: string; email: string; name: string; groups?: string[] }
  | { source: "test-account"; email: string; name: string; empId: number; role: Role };
```

For a directory user, `email` is the user's `mail` (or `userPrincipalName`) in lower case and `name` is their `displayName`, or the part of
the email before `@` when there is none. For a test account, `name` is the part of the email before `@`. `retryAfterSeconds` is only set
with `rate_limited`.

The library authenticates; it does not authorize. What the user may do (is it an active employee, which role) is for your app to decide
with the returned `email` or `empId`.

## Failure reasons

`result.reason` is always the exact cause. `result.message` is ready to show, in Spanish.

| `reason` | AD code | `message` (detailed mode) | Counts as a failed attempt |
|---|---|---|---|
| `invalid_input` | | Introduce un email y una contraseña válidos. | no |
| `invalid_credentials` | `52e`, `525`, no user, more than one user | Email o contraseña incorrectos. | **yes** |
| `locked` | `775` | La cuenta está bloqueada por demasiados intentos fallidos. Espera unos minutos o contacta con soporte. | no |
| `password_expired` | `532` | Tu contraseña ha caducado. Cámbiala y vuelve a intentarlo. | no |
| `must_change_password` | `773` | Debes cambiar tu contraseña antes de poder entrar. | no |
| `disabled` | `533` | La cuenta está deshabilitada. Contacta con soporte. | no |
| `account_expired` | `701` | La cuenta ha caducado. Contacta con soporte. | no |
| `logon_restricted` | `530`, `531` | No tienes permitido iniciar sesión ahora o desde este equipo. Contacta con soporte. | no |
| `rate_limited` | | Demasiados intentos. Espera unos minutos antes de volver a intentarlo. | no |

A wrong password and an unknown user get the same answer, so the result cannot be used to find out who has an account. AD reports an
expired, disabled or must-change account only when the password was right, so those detailed messages reveal nothing to someone
guessing. A locked account is reported as locked; anybody can cause that by failing on purpose, so it tells little. Use `messages:
"generic"` if you prefer to say nothing at all.

With `messages: "generic"`, every reason except `invalid_input`, `invalid_credentials` and `rate_limited` is shown as "Email o contraseña
incorrectos." The real reason stays in `result.reason` and in the event. `failureMessage(reason, mode)` gives the same text for your own
use, for example for a refusal that your app decides after the directory said yes.

## Errors that are thrown

`authenticate()` throws only when the problem is not the user's. All of these extend `AdAuthError` and have a `kind` and, in `cause`,
the original error. Log the class and the code of the cause, not its message: a driver's message can carry hosts or user data.

| Error | `kind` | When |
|---|---|---|
| `AdUnavailableError` | `unavailable` | The directory did not answer: refused, timed out, dropped. |
| `AdTlsError` | `tls` | The TLS handshake failed: untrusted or expired certificate, or a name that does not match. |
| `AdConfigError` | `config` | Missing or invalid settings, a bad CA, a badly written test account, or the **service account was rejected** (wrong or expired password, locked). Nothing a user can fix. |

`isAdAuthError(error)` is the same check as `error instanceof AdAuthError`. A directory failure is never counted as a failed attempt.

## Attempt limits

Each failed attempt is counted per email and, when you pass `ip`, per IP address, in a window. When a key reaches its maximum, the
answer is `rate_limited` with `retryAfterSeconds`, and **the directory is not contacted**, which is what keeps someone from locking an
account by failing on purpose.

```ts
type AttemptLimits = { maxPerEmail: number; maxPerIp: number; windowMs: number };
// default: { maxPerEmail: 5, maxPerIp: 30, windowMs: 15 * 60_000 }
```

- **Choosing `maxPerEmail`.** Keep it below the directory's lockout threshold (6 on this AD, checked with the service account), or
  somebody could lock another person's account before the limit stops them. Attempts from other applications also count
  toward AD's threshold, and this library cannot see them.
- **What counts.** Only `invalid_credentials`: a wrong password, an unknown user, an ambiguous email, a wrong test-account password. A locked,
  expired or disabled account, a directory failure, invalid input and a blocked answer do not count.
- **What clears.** A successful login clears the email's count. The IP's count is not cleared, so one address cannot reset its own count
  by logging into its own account between attempts.
- **The window** starts at the first failure and is fixed: the count is forgotten `windowMs` after it began.
- **Turn it off** with `limits: false`. Pass only what you change, for example `limits: { maxPerEmail: 3 }`.

### Sharing the count between instances

The default store lives in the memory of the process, holds at most 10,000 keys and drops the oldest beyond that. With several instances
the real limit is multiplied by their number. Pass an `attemptStore` to share it. Every method may return a promise:

```ts
type AttemptStore = {
  peek(key: string, now: number): { count: number; resetInMs: number } | Promise<{ count: number; resetInMs: number }>;
  fail(key: string, windowMs: number, now: number): void | Promise<void>;   // count one failure, opening a window if there is none
  clear(key: string): void | Promise<void>;                                   // forget a key
};
```

For example with Redis: `fail` does `INCR` and sets `PEXPIRE` to `windowMs` when the key is new; `peek` reads the value and `PTTL`; `clear`
does `DEL`. `createMemoryAttemptStore()` is the default implementation, and `DEFAULT_ATTEMPT_LIMITS` holds the default numbers.

## Response time

Every answer takes at least `minResponseMs` (default **700 ms**) from the start of the call, so the time does not show whether a user
exists, whether the password was wrong or whether the account is locked. It applies to successful logins, refusals, `invalid_input`
and `rate_limited`. It does not apply to thrown errors, which are returned as soon as they happen. A real directory round trip is
usually 300 ms to 1.5 s, so the pause rarely adds anything to a successful login. `minResponseMs: 0` turns it off.

## Test accounts

Test accounts sign in with one shared password and never reach the directory, which makes them usable without a directory account (CI,
demos, support). `loadTestAccounts(definitions, env = process.env)` reads them from the environment:

```ts
const testAccounts = () => loadTestAccounts<"admin" | "coordinator" | "employee">([
  { variable: "TEST_ACCOUNT_ADMIN", role: "admin" },
  { variable: "TEST_ACCOUNT_COORDINATOR", role: "coordinator" },
  { variable: "TEST_ACCOUNT_EMPLOYEE", role: "employee" },
]);
```

| Variable | Value |
|---|---|
| `TEST_ACCOUNTS_ENABLED` | Must be exactly `true`; anything else turns them off and `loadTestAccounts` returns `null`. |
| `TEST_ACCOUNTS_PASSWORD` | The shared password. Required when enabled. |
| the `variable` of each definition | `<employeeId>:<email>`, for example `3509:test.manager@solera.com`. |

It throws `AdConfigError` when enabled and: a variable does not have that format, an employee id is not a positive integer, two accounts
share an id or an email, or the password is missing. Emails are lower-cased.

`TEST_ACCOUNTS_ENABLED` is the only switch. They work in any environment, production included: that is a decision of each deployment.

The returned `TestAccountSet<Role>`:

| Member | |
|---|---|
| `accounts` | `{ email, empId, role }[]` |
| `empIds` | `Set<number>` of the employee ids. |
| `findByEmail(email)` | The account with that email (case-insensitive), or `null`. |
| `findByEmpId(empId)` | The account with that employee id, or `null` (also for `null` and `undefined`). |
| `verifyPassword(password)` | Compares with the shared password in constant time. |

Behavior in `authenticate()`: an email that is a test account is checked **only** against the shared password, never against the directory,
even when a real user has the same address. A wrong password counts as a failed attempt. The result is
`{ source: "test-account", email, name, empId, role }`. Linking the account to a user of your app by `empId` is up to the app.

## Events and logging

`onEvent` is called once per `authenticate()`, after the decision. A hook that throws is ignored.

```ts
type AuthEvent = {
  type: "success" | "failure" | "blocked" | "error";
  email: string;            // normalized
  ip?: string;
  source?: "ad" | "test-account";
  reason?: FailureReason;   // for "failure" and "blocked"
  detail?: string;          // "user_not_found" | "ambiguous_match" | "wrong_password"
  error?: AdAuthError;      // for "error"
  durationMs: number;
};
```

| `type` | When |
|---|---|
| `success` | The user signed in. |
| `failure` | The login was refused (any reason except `rate_limited`). |
| `blocked` | Refused by the attempt limits; the directory was not contacted. |
| `error` | The directory or the settings failed; `authenticate()` also throws. |

The password is never in an event. `detail` is for the log only: do not show it to the user, because it tells an unknown user from a
wrong password. The email and the IP are personal data; keep them in a log with the retention your company requires.

## Groups

- `allowedGroupDn` (setting): only members of that group can sign in. It uses AD's nested-group matching rule
  (`1.2.840.113556.1.4.1941`), so members of groups inside the group count. A user outside the group is `invalid_credentials`.
- `includeGroups: true` (option): `result.user.groups` lists the DNs of the groups the user is directly a member of (`memberOf`). Use it
  to give roles from groups. It is `[]` when the user has none.

## `checkConnection()`

```ts
checkConnection(): Promise<
  | { ok: true; tls: "ldaps" | "starttls" | "none"; durationMs: number }
  | { ok: false; kind: "unavailable" | "tls" | "config"; error: AdAuthError; durationMs: number }
>
```

Opens a connection, verifies the certificate, binds the service account and runs a search under `baseSearchGroup`. It never throws, so it
fits a health endpoint or a deployment check. A rejected service account or a search it is not allowed to make is `kind: "config"`. It
does not check any user's password. It takes a connection every time you call it: do not call it on every request.

## Checking the real directory

`bun run check:ad` runs the same code against the real AD, with the settings of `.env.ad-test`:

```
cp .env.ad-test.example .env.ad-test    # fill it in; the file is ignored by git
bun run check:ad                         # 1. connection, certificate and service account
bun run check:ad --wrong-password        # 2. also a user login, 3. and one login with a wrong password
```

Step 2 runs only with `AD_TEST_EMAIL` and `AD_TEST_PASSWORD` in that file. Step 3 counts as a failed logon of that account. Put the real
password in the file, never in a command line, a chat or a commit. The script prints reasons and times, never passwords.

## Other exports

| Export | |
|---|---|
| `escapeLdapFilter(value)` | Escapes `\`, `*`, `(`, `)` and NUL for an LDAP filter (RFC 4515). The library applies it to every value it puts in a filter. |
| `failureMessage(reason, mode?)` | The Spanish message of a reason. |
| `resolveAdConfig(config)` / `loadAdConfigFromEnv(env?)` | See [Settings](#settings). |
| `loadTestAccounts(definitions, env?)` | See [Test accounts](#test-accounts). |
| `createMemoryAttemptStore()` / `DEFAULT_ATTEMPT_LIMITS` | See [Attempt limits](#attempt-limits). |
| `AdAuthError`, `AdUnavailableError`, `AdTlsError`, `AdConfigError`, `isAdAuthError` | See [Errors](#errors-that-are-thrown). |
| types | `AdAuthenticator`, `AdAuthenticatorOptions`, `AdConfig`, `ResolvedAdConfig`, `TlsMode`, `AdErrorKind`, `AuthResult`, `AuthUser`, `AuthEvent`, `ConnectionCheck`, `FailureReason`, `MessageMode`, `AttemptLimits`, `AttemptStore`, `TestAccount`, `TestAccountDefinition`, `TestAccountSet`, `ConnectionFactory`, `DirectoryConnection`, `SearchEntry` |

## Using it in Next.js

Create the authenticator once per process, on first use, and keep it on `globalThis` so that every route and the hot reload share the
same attempt counters:

```ts
// lib/auth/directory.ts
import { createAdAuthenticator, loadAdConfigFromEnv, type AdAuthenticator } from "@pablosla/ad-auth";

const holder = globalThis as typeof globalThis & { __adAuthenticator?: AdAuthenticator<UserRole> };

export function getAdAuthenticator() {
  holder.__adAuthenticator ??= createAdAuthenticator<UserRole>({ config: () => loadAdConfigFromEnv(), /* ... */ });
  return holder.__adAuthenticator;
}
```

- Read the client address from the proxy header only when you trust the proxy (`x-real-ip` behind Traefik, behind a flag such as
  `TRUST_PROXY_IP_HEADERS=true`), and pass it as `ip`. Otherwise leave it out.
- Show `result.message` for refusals, and a fixed "service unavailable" text for `AdAuthError`.
- Keep the call on the server: it needs Node's `net` and `tls`.

## Deploying

1. Point `INTEGRATION_LDAP_URL` to `ldaps://<domain controller>:3269`.
2. Give the container the company root CA: `INTEGRATION_LDAP_CA_PEM` (one line with `\n`) works with `env_file` and needs no volume;
   `INTEGRATION_LDAP_CA_FILE` needs the file mounted.
3. Check it from the server with `bun run check:ad`, or call `checkConnection()` from a health endpoint.
4. The root CA has its own expiry and so does the domain controller's certificate: watch both.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `AdTlsError`, "unable to get local issuer certificate" | The company root CA is missing: set `INTEGRATION_LDAP_CA_FILE` or `INTEGRATION_LDAP_CA_PEM`. |
| `AdTlsError`, a name mismatch | The URL uses an address or an alias that is not in the certificate's names. Use the host name it lists. |
| `AdConfigError`, "service account rejected" | The service account's password is wrong, expired or the account is locked. |
| `AdConfigError` about `ldap://` | Use `ldaps://`, or `INTEGRATION_LDAP_STARTTLS=true`, or accept clear text with `INTEGRATION_LDAP_ALLOW_INSECURE=true`. |
| `AdUnavailableError` | Port blocked, host name unresolved, or the controller is down. Try `check:ad` from the same network as the app. |
| Everybody gets `invalid_credentials` | The user is not under `baseSearchGroup`, or searching port `636` with a base above its domain (use `3269`). |
| A user gets `rate_limited` with a correct password | Five wrong attempts in 15 minutes, from this app. They wait `retryAfterSeconds`. |
| Limits do not hold with several instances | The default store is per process: pass a shared `attemptStore`. |

## Security notes

- Encrypt the connection. Without it, the user's password and the service account's cross the network in clear text.
- Never turn certificate verification off to make an error go away: install the CA.
- Never log the password, and log errors by class and code. Events carry the email and the IP, which are personal data.
- Use a dedicated service account with read-only access to the user directory, and a long password that you rotate.
- Keep `maxPerEmail` below the lockout threshold.
- Show `detail` of an event to nobody: it tells an unknown user from a wrong password.

## Development

```
bun install
bun test               # unit tests with a fake directory that speaks AD's error messages
bun run typecheck
bun run build          # compiles src/ to dist/
```

The tests do not reach a real directory; `bun run check:ad` does.
