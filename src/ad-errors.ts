import { AdConfigError, AdTlsError, AdUnavailableError, type AdAuthError } from "./errors.js";
import type { FailureReason } from "./failure.js";

/**
 * Active Directory puts the reason of a refused bind in the message, as `data <hex>`:
 * 525 no such user, 52e wrong password, 530/531 logon restricted, 532 password expired, 533 disabled,
 * 701 account expired, 773 must change password, 775 locked out.
 */
const SUB_CODE = /data ([0-9a-f]{3})/i;

const REASON_BY_SUB_CODE: Record<string, FailureReason> = {
  "525": "invalid_credentials",
  "52e": "invalid_credentials",
  "530": "logon_restricted",
  "531": "logon_restricted",
  "532": "password_expired",
  "533": "disabled",
  "701": "account_expired",
  "773": "must_change_password",
  "775": "locked",
};

const TLS_CODES = new Set([
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "CERT_UNTRUSTED",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "ERR_SSL_WRONG_VERSION_NUMBER",
]);

const messageOf = (error: unknown) => (error instanceof Error ? error.message : String(error));
const nameOf = (error: unknown) => (error instanceof Error ? error.name : "");
const codeOf = (error: unknown) => String((error as { code?: unknown } | null)?.code ?? "");

/** True when the error is the directory refusing a bind, as opposed to the directory not being reachable. */
export function isBindRejection(error: unknown): boolean {
  return nameOf(error) === "InvalidCredentialsError" || SUB_CODE.test(messageOf(error));
}

/** The reason a user's bind was refused, or null when the error is not a refusal (the directory is the problem). */
export function bindFailureReason(error: unknown): FailureReason | null {
  const subCode = SUB_CODE.exec(messageOf(error))?.[1]?.toLowerCase();
  if (subCode && REASON_BY_SUB_CODE[subCode]) return REASON_BY_SUB_CODE[subCode];
  return isBindRejection(error) ? "invalid_credentials" : null;
}

/** Turns a connection-level error into the error the app handles: certificate problems apart from an unreachable directory. */
export function infrastructureError(error: unknown): AdAuthError {
  if (TLS_CODES.has(codeOf(error)) || /certificate|self.signed|altname|ssl routines/i.test(messageOf(error))) return new AdTlsError(error);
  return new AdUnavailableError(error);
}

/** The service account is used to find users: if the directory refuses it, no user can ever sign in. */
export function serviceAccountError(error: unknown): AdAuthError {
  if (isBindRejection(error)) {
    return new AdConfigError("El directorio rechazó la cuenta de servicio (INTEGRATION_LDAP_ACCESSACCOUNT_*): revisa su usuario, su contraseña y si está bloqueada o caducada.", error);
  }
  return infrastructureError(error);
}
