/** Why a login was refused. `invalid_credentials` also covers "no such user", so the two cannot be told apart. */
export type FailureReason =
  | "invalid_input"
  | "invalid_credentials"
  | "locked"
  | "password_expired"
  | "must_change_password"
  | "disabled"
  | "account_expired"
  | "logon_restricted"
  | "rate_limited";

export type MessageMode = "detailed" | "generic";

const MESSAGES: Record<FailureReason, string> = {
  invalid_input: "Introduce un email y una contraseña válidos.",
  invalid_credentials: "Email o contraseña incorrectos.",
  locked: "La cuenta está bloqueada por demasiados intentos fallidos. Espera unos minutos o contacta con soporte.",
  password_expired: "Tu contraseña ha caducado. Cámbiala y vuelve a intentarlo.",
  must_change_password: "Debes cambiar tu contraseña antes de poder entrar.",
  disabled: "La cuenta está deshabilitada. Contacta con soporte.",
  account_expired: "La cuenta ha caducado. Contacta con soporte.",
  logon_restricted: "No tienes permitido iniciar sesión ahora o desde este equipo. Contacta con soporte.",
  rate_limited: "Demasiados intentos. Espera unos minutos antes de volver a intentarlo.",
};

/** Reasons that say nothing a stranger could use: they are shown as is even in generic mode. */
const ALWAYS_SHOWN = new Set<FailureReason>(["invalid_input", "rate_limited", "invalid_credentials"]);

/**
 * The message to show for a failure. Active Directory only reports locked, expired or disabled accounts when the password
 * was right, so showing them does not help someone guessing; `generic` hides them anyway for apps that prefer it.
 */
export function failureMessage(reason: FailureReason, mode: MessageMode = "detailed"): string {
  if (mode === "generic" && !ALWAYS_SHOWN.has(reason)) return MESSAGES.invalid_credentials;
  return MESSAGES[reason];
}
