import { AdAuthError, createAdAuthenticator, loadAdConfigFromEnv } from "../src/index.js";

/**
 * Checks the real directory with the settings in .env.ad-test (never committed):
 *   bun run check:ad                  the connection, the certificate and the service account
 * With AD_TEST_EMAIL and AD_TEST_PASSWORD in the file it also signs that user in, and with --wrong-password it also tries a wrong
 * password once (it counts as a failed logon for that account).
 */
const authenticator = createAdAuthenticator({
  config: () => loadAdConfigFromEnv(),
  limits: false,
  minResponseMs: 0,
  onWarning: (message) => console.warn(`AVISO: ${message}`),
  onEvent: (event) => console.log(`  evento: ${event.type}${event.reason ? ` (${event.reason})` : ""}${event.detail ? ` [${event.detail}]` : ""} en ${event.durationMs} ms`),
});

const describeError = (error: unknown) => (error instanceof AdAuthError ? `${error.name}: ${error.message}${error.cause instanceof Error ? ` (${error.cause.message.slice(0, 160)})` : ""}` : String(error));

console.log("1. Conexión y cuenta de servicio");
const check = await authenticator.checkConnection();
if (!check.ok) {
  console.log(`   FALLA [${check.kind}] ${describeError(check.error)}`);
  process.exit(1);
}
console.log(`   OK: cifrado ${check.tls}, ${check.durationMs} ms`);

const email = process.env.AD_TEST_EMAIL;
const password = process.env.AD_TEST_PASSWORD;
if (!email || !password) {
  console.log("2. Login de usuario: omitido (define AD_TEST_EMAIL y AD_TEST_PASSWORD en .env.ad-test)");
  process.exit(0);
}

console.log("2. Login del usuario de prueba");
try {
  const result = await authenticator.authenticate(email, password);
  console.log(result.ok ? `   OK: ${result.user.source}, nombre "${result.user.name}", email ${result.user.email}` : `   RECHAZADO (${result.reason}): ${result.message}`);
} catch (error) {
  console.log(`   FALLA ${describeError(error)}`);
  process.exit(1);
}

if (process.argv.includes("--wrong-password")) {
  console.log("3. Contraseña incorrecta (cuenta como un intento fallido)");
  const result = await authenticator.authenticate(email, `${password}-incorrecta`);
  console.log(result.ok ? "   ERROR: aceptó una contraseña incorrecta" : `   RECHAZADO (${result.reason}): ${result.message}`);
  process.exit(result.ok ? 1 : 0);
}
