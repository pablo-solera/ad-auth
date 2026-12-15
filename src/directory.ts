import { Client } from "ldapts";
import type { ResolvedAdConfig } from "./config.js";

export type SearchEntry = Record<string, unknown> & { dn: string };

/** The part of an LDAP client the library uses. Tests replace it; production uses `ldapts`. */
export type DirectoryConnection = {
  startTLS(options: { ca?: string[]; servername: string }): Promise<void>;
  bind(dn: string, password: string): Promise<void>;
  search(base: string, options: { scope: "base" | "one" | "sub"; filter: string; attributes: string[]; sizeLimit?: number }): Promise<{ searchEntries: SearchEntry[] }>;
  unbind(): Promise<void>;
};

export type ConnectionFactory = (config: ResolvedAdConfig) => DirectoryConnection;

const tlsOptions = (config: ResolvedAdConfig) => ({
  servername: config.host,
  rejectUnauthorized: true,
  ...(config.caCertificates.length > 0 ? { ca: config.caCertificates } : {}),
});

export const ldaptsConnection: ConnectionFactory = (config) => {
  const client = new Client({
    url: config.url,
    connectTimeout: config.timeoutMs,
    timeout: config.timeoutMs,
    ...(config.tls === "ldaps" ? { tlsOptions: tlsOptions(config) } : {}),
  });
  return {
    startTLS: (options) => client.startTLS({ ...tlsOptions(config), ...options }),
    bind: (dn, password) => client.bind(dn, password),
    search: async (base, options) => ({ searchEntries: (await client.search(base, options)).searchEntries as SearchEntry[] }),
    unbind: () => client.unbind(),
  };
};

/** Opens a connection that is already encrypted when the settings say so. The caller must `unbind()` it. */
export async function openConnection(config: ResolvedAdConfig, factory: ConnectionFactory): Promise<DirectoryConnection> {
  const connection = factory(config);
  if (config.tls === "starttls") {
    try { await connection.startTLS({ servername: config.host, ...(config.caCertificates.length > 0 ? { ca: config.caCertificates } : {}) }); }
    catch (error) { await connection.unbind().catch(() => undefined); throw error; }
  }
  return connection;
}
