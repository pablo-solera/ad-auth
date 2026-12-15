export type AdErrorKind = "unavailable" | "tls" | "config";

/** Something other than the user's credentials went wrong: the directory, the connection or the settings. */
export class AdAuthError extends Error {
  readonly kind: AdErrorKind;

  constructor(kind: AdErrorKind, message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "AdAuthError";
    this.kind = kind;
  }
}

/** The directory did not answer (refused, timed out, dropped). */
export class AdUnavailableError extends AdAuthError {
  constructor(cause?: unknown) {
    super("unavailable", "No se pudo contactar con el servicio de autenticación.", cause);
    this.name = "AdUnavailableError";
  }
}

/** The TLS handshake failed: untrusted or expired certificate, or a name that does not match. */
export class AdTlsError extends AdAuthError {
  constructor(cause?: unknown) {
    super("tls", "No se pudo establecer una conexión segura con el servicio de autenticación.", cause);
    this.name = "AdTlsError";
  }
}

/** The settings are missing or invalid, or the service account was rejected. Nothing a user can fix. */
export class AdConfigError extends AdAuthError {
  constructor(message: string, cause?: unknown) {
    super("config", message, cause);
    this.name = "AdConfigError";
  }
}

export const isAdAuthError = (error: unknown): error is AdAuthError => error instanceof AdAuthError;
