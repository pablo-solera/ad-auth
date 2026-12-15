# Changelog

## [0.2.1] - 2026-12-15

### Documentation

- The README is reorganized around configuration: every environment variable and option with what it does, whether it is required, its default and the conditions between them, plus ready-made configurations.

## [0.2.0] - 2026-12-15

### Changed

- **attempt limits**: the methods of `AttemptStore` may return promises, so the failed-attempt count can live in Redis or a database and be shared between instances. Synchronous stores keep working.

### Documentation

- A complete README: every setting, environment variable, option, result, error, event and security note.

## [0.1.0] - 2026-12-15

First release.

- `createAdAuthenticator`: service-account search plus a bind with the user's own DN; `authenticate()` returns the user or the reason it was refused, and `checkConnection()` for health checks.
- Encryption: `ldaps://` or StartTLS with certificate verification and a configurable company CA. Plain `ldap://` needs an explicit opt-in.
- AD bind errors translated to `locked`, `password_expired`, `must_change_password`, `disabled`, `account_expired`, `logon_restricted` and `invalid_credentials`, with Spanish messages (detailed or generic).
- `AdUnavailableError`, `AdTlsError` and `AdConfigError` for the problems that are not the user's.
- Attempt limits per email and per IP, below the directory's lockout threshold; a minimum response time.
- Test accounts from environment variables, switched on by `TEST_ACCOUNTS_ENABLED`.
- Optional group filter (nested groups) and group list in the result.
