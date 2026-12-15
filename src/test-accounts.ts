import { createHash, timingSafeEqual } from "node:crypto";
import { AdConfigError } from "./errors.js";

export type TestAccount<Role extends string = string> = { email: string; empId: number; role: Role };

export type TestAccountDefinition<Role extends string = string> = {
  /** The variable that holds the account, as `<employeeId>:<email>`, for example `TEST_ACCOUNT_ADMIN`. */
  variable: string;
  role: Role;
};

export type TestAccountSet<Role extends string = string> = {
  accounts: readonly TestAccount<Role>[];
  empIds: ReadonlySet<number>;
  findByEmail(email: string): TestAccount<Role> | null;
  findByEmpId(empId: number | null | undefined): TestAccount<Role> | null;
  /** Compares in constant time. */
  verifyPassword(password: string): boolean;
};

const digest = (value: string) => createHash("sha256").update(value).digest();

/**
 * Test accounts sign in with one shared password instead of Active Directory. `TEST_ACCOUNTS_ENABLED=true` is the only switch,
 * so they work in any environment, production included: that is a decision of the deployment, not of this library.
 * Returns null when they are off. Throws `AdConfigError` when they are on and badly configured.
 */
export function loadTestAccounts<Role extends string>(
  definitions: readonly TestAccountDefinition<Role>[],
  env: Record<string, string | undefined> = process.env,
): TestAccountSet<Role> | null {
  if (env.TEST_ACCOUNTS_ENABLED !== "true") return null;

  const accounts = definitions.map(({ variable, role }): TestAccount<Role> => {
    const match = env[variable]?.trim().match(/^(\d+):([^\s@]+@[^\s@]+)$/);
    if (!match) throw new AdConfigError(`${variable} must have the format <employeeId>:<email>.`);
    const empId = Number(match[1]);
    if (!Number.isSafeInteger(empId) || empId <= 0) throw new AdConfigError(`${variable} must contain a positive employee id.`);
    return { email: match[2].toLowerCase(), empId, role };
  });

  if (new Set(accounts.map((account) => account.empId)).size !== accounts.length || new Set(accounts.map((account) => account.email)).size !== accounts.length) {
    throw new AdConfigError("Test account employee ids and emails must be unique.");
  }

  const password = env.TEST_ACCOUNTS_PASSWORD;
  if (!password) throw new AdConfigError("TEST_ACCOUNTS_PASSWORD must be set when test accounts are enabled.");
  const expected = digest(password);

  return {
    accounts,
    empIds: new Set(accounts.map((account) => account.empId)),
    findByEmail: (email) => accounts.find((account) => account.email === email.trim().toLowerCase()) ?? null,
    findByEmpId: (empId) => (empId == null ? null : accounts.find((account) => account.empId === empId) ?? null),
    verifyPassword: (candidate) => timingSafeEqual(digest(candidate), expected),
  };
}
