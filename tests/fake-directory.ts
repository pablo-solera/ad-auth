import type { ConnectionFactory, DirectoryConnection, SearchEntry } from "../src/directory.js";

export type FakeUser = { dn: string; mail: string; password: string; displayName?: string; bindError?: string; memberOf?: string[] };

export const adMessage = (code: string) => `80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data ${code}, v4563`;

export class FakeBindError extends Error {
  constructor(message: string, name = "InvalidCredentialsError") { super(message); this.name = name; }
}

export type FakeDirectory = {
  factory: ConnectionFactory;
  calls: { binds: string[]; searches: Array<{ base: string; filter: string; attributes: string[] }>; startTls: number; connections: number; unbinds: number };
  failWith?: Error;
};

export function fakeDirectory(users: FakeUser[], service = { upn: "svc@example.com", password: "service-secret" }): FakeDirectory {
  const directory: FakeDirectory = { calls: { binds: [], searches: [], startTls: 0, connections: 0, unbinds: 0 }, factory: () => connection() };

  function connection(): DirectoryConnection {
    directory.calls.connections += 1;
    return {
      async startTLS() { directory.calls.startTls += 1; if (directory.failWith) throw directory.failWith; },
      async bind(dn, password) {
        directory.calls.binds.push(dn);
        if (directory.failWith) throw directory.failWith;
        if (dn === service.upn) {
          if (password !== service.password) throw new FakeBindError(adMessage("52e"));
          return;
        }
        const user = users.find((candidate) => candidate.dn === dn);
        if (!user) throw new FakeBindError(adMessage("525"));
        if (user.bindError) throw new FakeBindError(adMessage(user.bindError));
        if (user.password !== password) throw new FakeBindError(adMessage("52e"));
      },
      async search(base, options) {
        directory.calls.searches.push({ base, filter: options.filter, attributes: options.attributes });
        const matches = users.filter((user) => options.filter.includes(`(mail=${user.mail})`));
        return { searchEntries: matches.map((user): SearchEntry => ({ dn: user.dn, mail: user.mail, displayName: user.displayName ?? "", userPrincipalName: user.mail, ...(user.memberOf ? { memberOf: user.memberOf } : {}) })) };
      },
      async unbind() { directory.calls.unbinds += 1; },
    };
  }
  return directory;
}

export const baseConfig = {
  url: "ldaps://dc.example.com:636",
  serviceAccountUpn: "svc@example.com",
  serviceAccountPassword: "service-secret",
  baseSearchGroup: "DC=example,DC=com",
};

export const alice: FakeUser = { dn: "CN=Alice,OU=Staff,DC=example,DC=com", mail: "alice@example.com", password: "correct horse", displayName: "Alice Smith" };
