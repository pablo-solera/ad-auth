# @pablosla/ad-auth

Authenticate users against Active Directory over LDAP, once, for every app.

An app asks `authenticate(email, password)` and gets the user, or the reason the login was refused. The library finds the user with a
service account, checks the password with the user's own bind, and takes care of the things each app used to get slightly wrong:
encryption, the many ways AD says no, attempt limits and test accounts.

```ts
import { createAdAuthenticator, loadAdConfigFromEnv, loadTestAccounts, AdAuthError } from "@pablosla/ad-auth";

const auth = createAdAuthenticator({
  config: () => loadAdConfigFromEnv(),          // read on first use: importing needs no environment
  testAccounts: () => loadTestAccounts([
    { variable: "TEST_ACCOUNT_ADMIN", role: "admin" },
    { variable: "TEST_ACCOUNT_EMPLOYEE", role: "employee" },
  ]),
  onEvent: (event) => logger.info("login", event), // never contains a password
});

try {
  const result = await auth.authenticate(email, password, { ip: clientIp });
  if (!result.ok) return { error: result.message };   // result.reason says why
  // result.user: { source: "ad", dn, email, name } or { source: "test-account", email, name, empId, role }
} catch (error) {
  if (error instanceof AdAuthError) { /* the directory or the settings, not the user: show "service unavailable" */ }
  throw error;
}
```

## Settings

Read by `loadAdConfigFromEnv()` from the variables the apps already use:

| Variable | |
|---|---|
| `INTEGRATION_LDAP_URL` | `ldaps://host:3269` (global catalog, every domain of the forest) or `ldaps://host:636` (one domain) |
| `INTEGRATION_LDAP_ACCESSACCOUNT_UPN` | Service account, as `user@domain` (its full DN is refused by AD with error 52e) |
| `INTEGRATION_LDAP_ACCESSACCOUNT_PWD` | Its password |
| `INTEGRATION_LDAP_USER_BASESEARCHGROUP` | Where users are searched, for example `DC=example,DC=com` |
| `INTEGRATION_LDAP_ALLOWED_GROUP_DN` | Optional. Only members (nested groups included) can sign in |
| `INTEGRATION_LDAP_CA_FILE` / `INTEGRATION_LDAP_CA_PEM` | Company root CA, when it is not in the system store. A file path, or the PEM itself with `\n` |
| `INTEGRATION_LDAP_STARTTLS` | `true` upgrades an `ldap://` connection with StartTLS |
| `INTEGRATION_LDAP_ALLOW_INSECURE` | `true` accepts `ldap://` with no encryption. Passwords then travel in clear text, and `onWarning` is called |
| `INTEGRATION_LDAP_TIMEOUT_MS` | Default 8000 |

Plain `ldap://` is refused unless you opt in. The certificate is always verified; use the CA setting instead of turning that off.

## What it returns

`result.reason` is one of `invalid_credentials`, `locked`, `password_expired`, `must_change_password`, `disabled`, `account_expired`,
`logon_restricted`, `rate_limited` or `invalid_input`, and `result.message` is ready to show, in Spanish. Pass `messages: "generic"` to
always say "Email o contraseña incorrectos." (the reason stays in `result.reason` and in the event). A wrong password and an unknown user
are indistinguishable. AD only reports a locked, expired or disabled account when the password was right, so the detailed messages do not
help someone guessing.

It **throws** (all extend `AdAuthError`, with `kind`) only when the problem is not the user's:

- `AdUnavailableError`: the directory did not answer.
- `AdTlsError`: the certificate is untrusted, expired or for another name.
- `AdConfigError`: bad settings, or the service account was rejected.

## Attempt limits

By default, 5 failed attempts per email and 30 per IP in 15 minutes; after that the directory is not asked again and the result is
`rate_limited` with `retryAfterSeconds`. Keep the per-email limit below the directory's lockout threshold (6 on this AD), or anybody could
lock somebody else's account. Only wrong credentials count, and a success clears the email's count. The counters live in memory; pass an
`attemptStore` to share them between instances. Every answer takes at least `minResponseMs` (700 ms) so the time does not reveal whether a
user exists.

## Test accounts

`TEST_ACCOUNTS_ENABLED=true`, `TEST_ACCOUNTS_PASSWORD` and one variable per account, as `<employeeId>:<email>`. They sign in with the
shared password and never reach the directory. It is the only switch: they work in any environment, production included.

## Checking a deployment

`auth.checkConnection()` opens the connection, verifies the certificate and binds the service account. It never throws, which makes it
fit for a health check. To try the real directory from a machine:

```
cp .env.ad-test.example .env.ad-test   # fill it in; never commit it
bun run check:ad                        # connection, certificate and service account
bun run check:ad --wrong-password       # plus a user login (AD_TEST_EMAIL / AD_TEST_PASSWORD) and one wrong password
```

## Development

`bun test` (unit tests with a fake directory that speaks AD's error messages), `bun run typecheck`, `bun run build`.
