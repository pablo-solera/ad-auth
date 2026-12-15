# @pablosla/ad-auth

Sign users in against Active Directory over LDAP, once, for every app.

An app calls `authenticate(email, password)` and gets the user, or the reason the login was refused. The library finds the user with a
service account, checks the password with the user's own bind, and takes care of what each app used to do slightly differently:
encryption and certificates, the many ways AD says no, limits on failed attempts, the response time and test accounts.

- [Quick start](#quick-start)
- **Configuration**
  - [Overview: where each option goes](#overview-where-each-option-goes)
  - [1. Connection settings (environment variables)](#1-connection-settings-environment-variables)
  - [2. Test accounts (environment variables)](#2-test-accounts-environment-variables)
  - [3. Authenticator options (code)](#3-authenticator-options-code)
  - [4. Attempt limits (code)](#4-attempt-limits-code)
  - [Ready-made configurations](#ready-made-configurations)
  - [What is checked at startup](#what-is-checked-at-startup)
- **Reference**
  - [How a login works](#how-a-login-works) · [`authenticate()`](#authenticate) · [Failure reasons](#failure-reasons) · [Errors that are thrown](#errors-that-are-thrown)
  - [Attempt limits in detail](#attempt-limits-in-detail) · [Response time](#response-time) · [Test accounts in detail](#test-accounts-in-detail)
  - [Events and logging](#events-and-logging) · [Groups](#groups) · [Encryption and certificates](#encryption-and-certificates)
  - [`checkConnection()`](#checkconnection) · [Checking the real directory](#checking-the-real-directory) · [Other exports](#other-exports)
  - [Using it in Next.js](#using-it-in-nextjs) · [Troubleshooting](#troubleshooting) · [Security notes](#security-notes) · [Development](#development)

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

and in the `.env` of the app:

```
INTEGRATION_LDAP_URL=ldap://dc.example.com:3268
INTEGRATION_LDAP_ACCESSACCOUNT_UPN=service-account@example.com
INTEGRATION_LDAP_ACCESSACCOUNT_PWD=...
INTEGRATION_LDAP_USER_BASESEARCHGROUP=DC=example,DC=com
INTEGRATION_LDAP_ALLOW_INSECURE=true
```

---

# Configuration

## Overview: where each option goes

| # | What | Where it is set | Required |
|---|---|---|---|
| 1 | **Connection settings**: which directory, which service account, how the connection is protected | Environment variables `INTEGRATION_LDAP_*`, read by `loadAdConfigFromEnv()`; or the `AdConfig` object in code | 4 settings are required |
| 2 | **Test accounts**: accounts that sign in with a shared password | Environment variables `TEST_ACCOUNT*`, read by `loadTestAccounts()` | No. Off unless `TEST_ACCOUNTS_ENABLED=true` |
| 3 | **Authenticator options**: messages, response time, groups, logging, test hooks | The object passed to `createAdAuthenticator()` | Only `config` |
| 4 | **Attempt limits**: how many failed logins are allowed | The `limits` option | No. On by default |

"Required" means that without it the library throws an `AdConfigError` when the first login is attempted (not when the module is
imported, if `config` is a function). "Optional" options have the default shown.

## 1. Connection settings (environment variables)

`loadAdConfigFromEnv(env = process.env)` reads these and returns an `AdConfig`. The same settings are the fields of `AdConfig` if you build
the object yourself (see the last column).

| Variable | Required | Default | What it does | `AdConfig` field |
|---|---|---|---|---|
| `INTEGRATION_LDAP_URL` | **Yes** | | The directory to connect to, as `ldaps://host:port` or `ldap://host:port`. Port `3268` / `3269` is the global catalog (plain / TLS) and finds users of **every domain of the forest**; `389` / `636` serve one domain only (a search above that domain fails with a referral error). See [Encryption](#encryption-and-certificates) for what each scheme needs. | `url` |
| `INTEGRATION_LDAP_ACCESSACCOUNT_UPN` | **Yes** | | The service account that searches for users, written as `user@domain`. Its full DN is refused by AD with error `52e`; the UPN works. It needs read access to the user directory and nothing else. | `serviceAccountUpn` |
| `INTEGRATION_LDAP_ACCESSACCOUNT_PWD` | **Yes** | | The service account's password. If AD rejects it, every login throws `AdConfigError`. | `serviceAccountPassword` |
| `INTEGRATION_LDAP_USER_BASESEARCHGROUP` | **Yes** | | Where users are searched, for example `DC=example,DC=com`. Users outside it cannot sign in. | `baseSearchGroup` |
| `INTEGRATION_LDAP_ALLOWED_GROUP_DN` | No | none (every user under the base can sign in) | Only members of this group, nested groups included, can sign in. Others are `invalid_credentials`. | `allowedGroupDn` |
| `INTEGRATION_LDAP_STARTTLS` | No, but see below | `false` | `true` upgrades a plain `ldap://` connection with StartTLS before any password is sent. Not allowed with `ldaps://`. Needs the server's certificate to be trusted (see the CA settings). | `startTls` |
| `INTEGRATION_LDAP_ALLOW_INSECURE` | No, but see below | `false` | `true` accepts `ldap://` with **no encryption**: the service account's password and every user's password travel in clear text. `onWarning` is called once. | `allowInsecure` |
| `INTEGRATION_LDAP_CA_FILE` | No | none (the system's trusted CAs) | Path to a PEM file with the certificate(s) that sign the server's: the company root CA when the system does not know it. An unreadable file is an `AdConfigError`. | `caCertificates` |
| `INTEGRATION_LDAP_CA_PEM` | No | none | The same certificate as the PEM text itself, with `\n` for the line breaks, so it fits on one line of an `.env` file. Can be used together with `CA_FILE`. Do not wrap it in double quotes in a Docker Compose `env_file`. | `caCertificates` |
| `INTEGRATION_LDAP_TIMEOUT_MS` | No | `8000` | Milliseconds to wait to connect and for each operation. A positive integer; anything else is an `AdConfigError`. | `timeoutMs` |

Conditions between the settings:

- The URL is `ldaps://`: nothing else is needed for encryption (`STARTTLS` must not be set).
- The URL is `ldap://`: **exactly one of** `INTEGRATION_LDAP_STARTTLS=true` or `INTEGRATION_LDAP_ALLOW_INSECURE=true` is required. With neither, the library refuses the URL. With both, StartTLS wins.
- A CA value that does not contain `BEGIN CERTIFICATE` is refused.
- A missing required variable is an `AdConfigError` that names it.
- Flags are `true` only when the value is `true` (any case, surrounding spaces ignored). Anything else is `false`.

If you build the object in code instead of using the environment, `AdConfig` has the same fields: `url`, `serviceAccountUpn`,
`serviceAccountPassword`, `baseSearchGroup` (required) and `allowedGroupDn`, `startTls`, `allowInsecure`, `caCertificates: string[]`,
`timeoutMs` (optional). `resolveAdConfig(config)` validates it and fills in the defaults.

## 2. Test accounts (environment variables)

Test accounts sign in with one shared password and never reach the directory: CI, demos, support. They are optional and off by default.

| Variable | Required | What it does |
|---|---|---|
| `TEST_ACCOUNTS_ENABLED` | No | The only switch. Must be exactly `true`. Anything else, or missing, turns test accounts off and `loadTestAccounts()` returns `null`. |
| `TEST_ACCOUNTS_PASSWORD` | Yes, when enabled | The shared password of every test account. |
| One variable per account, named by you (`variable` in the definition), for example `TEST_ACCOUNT_ADMIN` | Yes, when enabled | `<employeeId>:<email>`, for example `3509:test.manager@solera.com`. The id must be a positive integer, and ids and emails must not repeat across accounts. Emails are lower-cased. |

The names of those per-account variables, and the role of each, are decided by the app in the call:

```ts
loadTestAccounts<"admin" | "coordinator" | "employee">([
  { variable: "TEST_ACCOUNT_ADMIN", role: "admin" },
  { variable: "TEST_ACCOUNT_COORDINATOR", role: "coordinator" },
  { variable: "TEST_ACCOUNT_EMPLOYEE", role: "employee" },
]);
```

`loadTestAccounts(definitions, env = process.env)`: `definitions` is required, `env` optional. When enabled it throws `AdConfigError` if
any account variable is missing or malformed, if ids or emails repeat, or if the password is missing. `TEST_ACCOUNTS_ENABLED` is the only
switch, so test accounts work in any environment, production included: that is a decision of each deployment.

## 3. Authenticator options (code)

```ts
createAdAuthenticator<Role extends string = string>(options): AdAuthenticator<Role>
```

| Option | Required | Type | Default | What it does |
|---|---|---|---|---|
| `config` | **Yes** | `AdConfig \| () => AdConfig` | | The connection settings of section 1. Pass a function (`() => loadAdConfigFromEnv()`) to read them on first use: then importing the module needs no environment, for example during `next build`. They are validated once and kept. |
| `testAccounts` | No | `TestAccountSet \| null \| () => TestAccountSet \| null` | none | The test accounts of section 2. A function is called on every login, so the switch can change without a restart. |
| `limits` | No | `Partial<AttemptLimits> \| false` | `{ maxPerEmail: 5, maxPerIp: 30, windowMs: 900000 }` | The attempt limits of section 4. `false` turns them off. Fields you leave out keep their default. |
| `attemptStore` | No | `AttemptStore` | in memory, per process | Where failed attempts are counted. Replace it to share the count between instances. |
| `minResponseMs` | No | `number` | `700` | Minimum duration of every answer, in milliseconds. `0` turns it off. |
| `messages` | No | `"detailed" \| "generic"` | `"detailed"` | `detailed`: `result.message` says when an account is locked, expired or disabled, or must change its password. `generic`: it always says "Email o contraseña incorrectos." (the real reason stays in `result.reason`). |
| `includeGroups` | No | `boolean` | `false` | Add the DNs of the user's groups to `result.user.groups`. |
| `onEvent` | No | `(event: AuthEvent) => void` | none | Called once per login with what happened. A hook that throws never fails the login. |
| `onWarning` | No | `(message: string) => void` | none | Called once, on first use, when the settings leave passwords unencrypted. |
| `connect` | No | `ConnectionFactory` | `ldapts` | Replaces the LDAP client. For tests. |
| `now` | No | `() => number` | `Date.now` | The clock of the limits and the response time. For tests. |

The `Role` type parameter is the type of the `role` of your test accounts. `authenticate()` also takes a per-call context, `{ ip?: string }`
(optional): the address of the client, for the per-IP limit. Pass it only when you trust where it comes from.

## 4. Attempt limits (code)

The `limits` option of section 3. Every field is optional; give only what you change, for example `limits: { maxPerEmail: 3 }`.

| Field | Default | What it does |
|---|---|---|
| `maxPerEmail` | `5` | Failed attempts allowed per email in the window. Keep it **below the directory's lockout threshold** (6 on this AD), or somebody could lock another person's account before the limit stops them. |
| `maxPerIp` | `30` | Failed attempts allowed per client address in the window. Only applies when the call passes `ip`. |
| `windowMs` | `900000` (15 minutes) | Length of the window, from the first failure. |

When a key reaches its maximum the answer is `rate_limited` (with `retryAfterSeconds`) and the directory is not contacted. Details in
[Attempt limits in detail](#attempt-limits-in-detail).

## Ready-made configurations

**TLS from the first byte (recommended)**
```
INTEGRATION_LDAP_URL=ldaps://dc.example.com:3269
INTEGRATION_LDAP_ACCESSACCOUNT_UPN=service-account@example.com
INTEGRATION_LDAP_ACCESSACCOUNT_PWD=...
INTEGRATION_LDAP_USER_BASESEARCHGROUP=DC=example,DC=com
INTEGRATION_LDAP_CA_PEM=-----BEGIN CERTIFICATE-----\nMIIF...\n-----END CERTIFICATE-----
```
(`CA_PEM` / `CA_FILE` only when the company CA is not in the system store.)

**StartTLS on the plain port**
```
INTEGRATION_LDAP_URL=ldap://dc.example.com:3268
INTEGRATION_LDAP_STARTTLS=true
INTEGRATION_LDAP_CA_PEM=...
# + the four required settings
```

**Plain `ldap://`, no encryption**
```
INTEGRATION_LDAP_URL=ldap://dc.example.com:3268
INTEGRATION_LDAP_ALLOW_INSECURE=true
# + the other three required settings
```

**Restrict to a group, with test accounts**
```
INTEGRATION_LDAP_ALLOWED_GROUP_DN=CN=App Users,OU=Groups,DC=example,DC=com
TEST_ACCOUNTS_ENABLED=true
TEST_ACCOUNTS_PASSWORD=...
TEST_ACCOUNT_ADMIN=9001:admin@test.local
```

## What is checked at startup

Nothing runs when the module is imported. On the first `authenticate()` or `checkConnection()`, the settings are validated and an
`AdConfigError` is thrown for: a missing required setting; a URL that is not valid, has no host, or is neither `ldap:` nor `ldaps:`;
`ldap://` with neither `STARTTLS` nor `ALLOW_INSECURE`; `STARTTLS` on an `ldaps://` URL; an invalid timeout; an unreadable CA file or a CA
that is not a certificate. Test accounts are validated when `loadTestAccounts()` runs: on each login when you pass it as a function, or at the point of the call when you pass the result.

---

# Reference

## How a login works

`authenticate(email, password, { ip })` does, in this order:

1. **Normalizes and validates the input.** The email is trimmed and lower-cased. It must be at most 254 characters, contain `@` and no
   whitespace; the password must be 1 to 256 characters. Otherwise the answer is `invalid_input` and the directory is not contacted.
   An empty password is never sent to AD, which would take it for an anonymous bind and accept it.
2. **Checks the attempt limits** for the email and the IP. Over a limit, the answer is `rate_limited` and the directory is not contacted.
3. **Test accounts.** If the email belongs to a test account, only the shared test password is checked and the directory is never asked.
4. **Searches the user** with the service account (a bind with its UPN, then a search under `baseSearchGroup`). No match, or more than one
   match, is `invalid_credentials`.
5. **Checks the password** by binding with the user's own DN. AD's reply tells whether the password was wrong or the account is locked,
   expired, disabled and so on.
6. **Waits** until `minResponseMs` have passed since the start, and answers.

Every connection that is opened is closed, also when something fails.

## `authenticate()`

```ts
authenticate(email: string, password: string, context?: { ip?: string }): Promise<AuthResult<Role>>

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
guessing. A locked account is reported as locked; anybody can cause that by failing on purpose, so it tells little. Use
`messages: "generic"` if you prefer to say nothing at all: every reason except `invalid_input`, `invalid_credentials` and `rate_limited`
is then shown as "Email o contraseña incorrectos." `failureMessage(reason, mode)` gives the same text for your own use, for example for a
refusal your app decides after the directory said yes.

## Errors that are thrown

`authenticate()` throws only when the problem is not the user's. All of these extend `AdAuthError`, with a `kind` and the original error
in `cause`. Log the class and the code of the cause, not its message: a driver's message can carry hosts or user data.

| Error | `kind` | When |
|---|---|---|
| `AdUnavailableError` | `unavailable` | The directory did not answer: refused, timed out, dropped. |
| `AdTlsError` | `tls` | The TLS handshake failed: untrusted or expired certificate, or a name that does not match. |
| `AdConfigError` | `config` | Missing or invalid settings, a bad CA, a badly written test account, or the **service account was rejected** (wrong or expired password, locked). Nothing a user can fix. |

`isAdAuthError(error)` is the same check as `error instanceof AdAuthError`. A directory failure is never counted as a failed attempt.

## Attempt limits in detail

Each failed attempt is counted per email and, when you pass `ip`, per IP address, in a window. When a key reaches its maximum, the answer
is `rate_limited` with `retryAfterSeconds`, and **the directory is not contacted**, which is what keeps someone from locking an account
by failing on purpose.

- **What counts.** Only `invalid_credentials`: a wrong password, an unknown user, an ambiguous email, a wrong test-account password. A
  locked, expired or disabled account, a directory failure, invalid input and a blocked answer do not count. Attempts from other
  applications also count toward AD's threshold, and this library cannot see them.
- **What clears.** A successful login clears the email's count. The IP's count is not cleared, so one address cannot reset its own count
  by logging into its own account between attempts.
- **The window** starts at the first failure and is fixed: the count is forgotten `windowMs` after it began.

### Sharing the count between instances

The default store lives in the memory of the process, holds at most 10,000 keys and drops the oldest beyond that. With several instances
the real limit is multiplied by their number. Pass an `attemptStore` to share it; every method may return a promise:

```ts
type AttemptStore = {
  peek(key: string, now: number): { count: number; resetInMs: number } | Promise<{ count: number; resetInMs: number }>;
  fail(key: string, windowMs: number, now: number): void | Promise<void>;   // count one failure, opening a window if there is none
  clear(key: string): void | Promise<void>;                                   // forget a key
};
```

With Redis: `fail` does `INCR` and sets `PEXPIRE` to `windowMs` when the key is new; `peek` reads the value and `PTTL`; `clear` does `DEL`.
`createMemoryAttemptStore()` is the default implementation and `DEFAULT_ATTEMPT_LIMITS` holds the default numbers.

## Response time

Every answer takes at least `minResponseMs` (default **700 ms**) from the start of the call, so the time does not show whether a user
exists, whether the password was wrong or whether the account is locked. It applies to successful logins, refusals, `invalid_input`
and `rate_limited`. It does not apply to thrown errors, which are returned as soon as they happen. A real directory round trip is
usually 300 ms to 1.5 s, so the pause rarely adds anything to a successful login.

## Test accounts in detail

The returned `TestAccountSet<Role>`:

| Member | |
|---|---|
| `accounts` | `{ email, empId, role }[]` |
| `empIds` | `Set<number>` of the employee ids. |
| `findByEmail(email)` | The account with that email (case-insensitive), or `null`. |
| `findByEmpId(empId)` | The account with that employee id, or `null` (also for `null` and `undefined`). |
| `verifyPassword(password)` | Compares with the shared password in constant time. |

In `authenticate()`, an email that is a test account is checked **only** against the shared password, never against the directory, even
when a real user has the same address. A wrong password counts as a failed attempt. The result is
`{ source: "test-account", email, name, empId, role }`; linking the account to a user of your app by `empId` is up to the app.

## Events and logging

`onEvent` is called once per `authenticate()`, after the decision.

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

The password is never in an event. `detail` is for the log only: do not show it to the user, because it tells an unknown user from a wrong
password. The email and the IP are personal data; keep them in a log with the retention your company requires.

## Groups

- `INTEGRATION_LDAP_ALLOWED_GROUP_DN` (setting): only members of that group can sign in. It uses AD's nested-group matching rule
  (`1.2.840.113556.1.4.1941`), so members of groups inside the group count.
- `includeGroups: true` (option): `result.user.groups` lists the DNs of the groups the user is directly a member of (`memberOf`). Use it
  to give roles from groups. It is `[]` when the user has none.

## Encryption and certificates

| URL | Settings | Result |
|---|---|---|
| `ldaps://host:3269` | none | TLS from the first byte. **Recommended.** |
| `ldap://host:3268` | `STARTTLS=true` | Plain connection upgraded with StartTLS before the bind. |
| `ldap://host:3268` | `ALLOW_INSECURE=true` | No encryption. The service account's password and every user's password travel in clear text. `onWarning` is called once. |
| `ldap://host:3268` | none | Refused with an `AdConfigError`. |

With `ldaps://` or StartTLS the server certificate is **always verified**: its chain, its expiry and that it is issued for the host in the
URL. There is no option to switch that off; give the library the CA instead. When a CA is set it replaces the system trust store for these
connections, so include every root you need. With `ALLOW_INSECURE` there is no TLS and no certificate is involved.

A company CA that is not in the system store is the usual case (a container does not use the host's certificates). Get its root
certificate (it is also published in the directory, under `CN=AIA,CN=Public Key Services,CN=Services,CN=Configuration`), check its SHA-256
fingerprint with the PKI team, and pass it with `INTEGRATION_LDAP_CA_FILE` or `INTEGRATION_LDAP_CA_PEM`.

| Problem | What you get |
|---|---|
| The CA is not trusted, the certificate expired, or its name does not match the host | `AdTlsError` |
| Connection refused, timed out or dropped | `AdUnavailableError` |

## `checkConnection()`

```ts
checkConnection(): Promise<
  | { ok: true; tls: "ldaps" | "starttls" | "none"; durationMs: number }
  | { ok: false; kind: "unavailable" | "tls" | "config"; error: AdAuthError; durationMs: number }
>
```

Opens a connection, verifies the certificate, binds the service account and runs a search under `baseSearchGroup`. It never throws, so it
fits a health endpoint or a deployment check. A rejected service account or a search it is not allowed to make is `kind: "config"`. It does
not check any user's password. It opens a connection each time: do not call it on every request.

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
| `resolveAdConfig(config)` / `loadAdConfigFromEnv(env?)` | See [Connection settings](#1-connection-settings-environment-variables). |
| `loadTestAccounts(definitions, env?)` | See [Test accounts](#2-test-accounts-environment-variables). |
| `createMemoryAttemptStore()` / `DEFAULT_ATTEMPT_LIMITS` | See [Attempt limits](#attempt-limits-in-detail). |
| `AdAuthError`, `AdUnavailableError`, `AdTlsError`, `AdConfigError`, `isAdAuthError` | See [Errors](#errors-that-are-thrown). |
| types | `AdAuthenticator`, `AdAuthenticatorOptions`, `AdConfig`, `ResolvedAdConfig`, `TlsMode`, `AdErrorKind`, `AuthResult`, `AuthUser`, `AuthEvent`, `ConnectionCheck`, `FailureReason`, `MessageMode`, `AttemptLimits`, `AttemptStore`, `TestAccount`, `TestAccountDefinition`, `TestAccountSet`, `ConnectionFactory`, `DirectoryConnection`, `SearchEntry` |

## Using it in Next.js

Create the authenticator once per process, on first use, and keep it on `globalThis` so that every route and the hot reload share the same
attempt counters:

```ts
// lib/auth/directory.ts
import { createAdAuthenticator, loadAdConfigFromEnv, type AdAuthenticator } from "@pablosla/ad-auth";

const holder = globalThis as typeof globalThis & { __adAuthenticator?: AdAuthenticator<UserRole> };

export function getAdAuthenticator() {
  holder.__adAuthenticator ??= createAdAuthenticator<UserRole>({ config: () => loadAdConfigFromEnv(), /* ... */ });
  return holder.__adAuthenticator;
}
```

- The client address is not read by the library. Take it from the proxy header (`x-real-ip` behind Traefik) only when you trust the proxy,
  for example behind a flag such as `TRUST_PROXY_IP_HEADERS=true` that is **an app convention, not a variable of this library**, and pass
  it as `ip`. Otherwise leave it out and only the per-email limit applies.
- Show `result.message` for refusals, and a fixed "service unavailable" text for `AdAuthError`.
- Keep the call on the server: it needs Node's `net` and `tls`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Every login says the service is unavailable, and the error is `AdConfigError` about `ldap://` | Use `ldaps://`, or `INTEGRATION_LDAP_STARTTLS=true`, or accept clear text with `INTEGRATION_LDAP_ALLOW_INSECURE=true`. |
| `AdTlsError`, "unable to get local issuer certificate" | The company root CA is missing: set `INTEGRATION_LDAP_CA_FILE` or `INTEGRATION_LDAP_CA_PEM`. |
| `AdTlsError`, a name mismatch | The URL uses an address or an alias that is not in the certificate's names. Use the host name it lists. |
| `AdConfigError`, "service account rejected" | The service account's password is wrong, expired or the account is locked. |
| `AdUnavailableError` | Port blocked, host name unresolved, or the controller is down. Try `check:ad` from the same network as the app. |
| Everybody gets `invalid_credentials` | The user is not under `INTEGRATION_LDAP_USER_BASESEARCHGROUP`, or port `636`/`389` is used with a base above its domain (use `3269`/`3268`). |
| A user gets `rate_limited` with a correct password | Five wrong attempts in 15 minutes, from this app. They wait `retryAfterSeconds`. |
| Limits do not hold with several instances | The default store is per process: pass a shared `attemptStore`. |
| The CA line is rejected in Docker | In a Compose `env_file`, do not wrap the value in double quotes (they expand `\n`), keep it on one line, and save the file as UTF-8 without BOM. |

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
