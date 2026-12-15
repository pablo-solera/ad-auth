import { readFileSync } from "node:fs";
import { AdConfigError } from "./errors.js";

export type TlsMode = "ldaps" | "starttls" | "none";

export type AdConfig = {
  /** `ldaps://host:port`, or `ldap://host:port` (then `startTls` or `allowInsecure` must say how it is protected). */
  url: string;
  /** The service account that searches for users. Its UPN (`user@domain`) works where its full DN is refused by AD (error 52e). */
  serviceAccountUpn: string;
  serviceAccountPassword: string;
  /** Where users are searched, for example `DC=example,DC=com`. */
  baseSearchGroup: string;
  /** Only members of this group (nested groups included) can sign in. */
  allowedGroupDn?: string;
  /** Upgrade a plain `ldap://` connection with StartTLS. */
  startTls?: boolean;
  /** Allow `ldap://` without any encryption: passwords travel in clear text. */
  allowInsecure?: boolean;
  /** PEM certificates that sign the server's: the company's root CA when it is not in the system store. */
  caCertificates?: string[];
  timeoutMs?: number;
};

export type ResolvedAdConfig = Required<Pick<AdConfig, "url" | "serviceAccountUpn" | "serviceAccountPassword" | "baseSearchGroup" | "timeoutMs">> & {
  allowedGroupDn?: string;
  caCertificates: string[];
  tls: TlsMode;
  host: string;
};

export const DEFAULT_TIMEOUT_MS = 8_000;

const required = (value: string | undefined, name: string) => {
  const trimmed = value?.trim();
  if (!trimmed) throw new AdConfigError(`${name} is required to authenticate against Active Directory.`);
  return trimmed;
};

/** Validates the settings and fills in the defaults. Plain `ldap://` is refused unless the app says it knows. */
export function resolveAdConfig(config: AdConfig): ResolvedAdConfig {
  const url = required(config.url, "INTEGRATION_LDAP_URL");
  let parsed: URL;
  try { parsed = new URL(url); } catch (error) { throw new AdConfigError("INTEGRATION_LDAP_URL is not a valid URL.", error); }
  if (parsed.protocol !== "ldap:" && parsed.protocol !== "ldaps:") throw new AdConfigError("INTEGRATION_LDAP_URL must use ldaps:// (or ldap:// with StartTLS).");
  if (!parsed.hostname) throw new AdConfigError("INTEGRATION_LDAP_URL has no host.");

  let tls: TlsMode;
  if (parsed.protocol === "ldaps:") {
    if (config.startTls) throw new AdConfigError("StartTLS is for ldap:// URLs; ldaps:// is already encrypted.");
    tls = "ldaps";
  } else if (config.startTls) tls = "starttls";
  else if (config.allowInsecure) tls = "none";
  else throw new AdConfigError("INTEGRATION_LDAP_URL uses ldap:// without encryption: use ldaps://, set INTEGRATION_LDAP_STARTTLS=true, or accept clear-text passwords with INTEGRATION_LDAP_ALLOW_INSECURE=true.");

  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new AdConfigError("The LDAP timeout must be a positive number of milliseconds.");

  return {
    url,
    host: parsed.hostname,
    tls,
    serviceAccountUpn: required(config.serviceAccountUpn, "INTEGRATION_LDAP_ACCESSACCOUNT_UPN"),
    serviceAccountPassword: required(config.serviceAccountPassword, "INTEGRATION_LDAP_ACCESSACCOUNT_PWD"),
    baseSearchGroup: required(config.baseSearchGroup, "INTEGRATION_LDAP_USER_BASESEARCHGROUP"),
    ...(config.allowedGroupDn?.trim() ? { allowedGroupDn: config.allowedGroupDn.trim() } : {}),
    caCertificates: config.caCertificates ?? [],
    timeoutMs,
  };
}

function readCertificates(env: Record<string, string | undefined>): string[] {
  const certificates: string[] = [];
  const file = env.INTEGRATION_LDAP_CA_FILE?.trim();
  if (file) {
    try { certificates.push(readFileSync(file, "utf8")); }
    catch (error) { throw new AdConfigError(`INTEGRATION_LDAP_CA_FILE cannot be read (${file}).`, error); }
  }
  const inline = env.INTEGRATION_LDAP_CA_PEM?.trim();
  if (inline) certificates.push(inline.replace(/\\n/g, "\n"));
  for (const pem of certificates) {
    if (!pem.includes("BEGIN CERTIFICATE")) throw new AdConfigError("The LDAP CA certificate is not a PEM certificate.");
  }
  return certificates;
}

const flag = (value: string | undefined) => value?.trim().toLowerCase() === "true";

/**
 * Reads the settings from the `INTEGRATION_LDAP_*` variables the apps already use, plus:
 * `INTEGRATION_LDAP_STARTTLS`, `INTEGRATION_LDAP_ALLOW_INSECURE`, `INTEGRATION_LDAP_CA_FILE` (path to a PEM bundle),
 * `INTEGRATION_LDAP_CA_PEM` (the PEM itself) and `INTEGRATION_LDAP_TIMEOUT_MS`.
 */
export function loadAdConfigFromEnv(env: Record<string, string | undefined> = process.env): AdConfig {
  const timeout = env.INTEGRATION_LDAP_TIMEOUT_MS?.trim();
  return {
    url: required(env.INTEGRATION_LDAP_URL, "INTEGRATION_LDAP_URL"),
    serviceAccountUpn: required(env.INTEGRATION_LDAP_ACCESSACCOUNT_UPN, "INTEGRATION_LDAP_ACCESSACCOUNT_UPN"),
    serviceAccountPassword: required(env.INTEGRATION_LDAP_ACCESSACCOUNT_PWD, "INTEGRATION_LDAP_ACCESSACCOUNT_PWD"),
    baseSearchGroup: required(env.INTEGRATION_LDAP_USER_BASESEARCHGROUP, "INTEGRATION_LDAP_USER_BASESEARCHGROUP"),
    ...(env.INTEGRATION_LDAP_ALLOWED_GROUP_DN?.trim() ? { allowedGroupDn: env.INTEGRATION_LDAP_ALLOWED_GROUP_DN.trim() } : {}),
    startTls: flag(env.INTEGRATION_LDAP_STARTTLS),
    allowInsecure: flag(env.INTEGRATION_LDAP_ALLOW_INSECURE),
    caCertificates: readCertificates(env),
    ...(timeout ? { timeoutMs: Number(timeout) } : {}),
  };
}
