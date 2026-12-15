const ESCAPES: Record<string, string> = {
  "\\": "\\5c",
  "*": "\\2a",
  "(": "\\28",
  ")": "\\29",
  "\0": "\\00",
};

/** Escapes a value for use inside an LDAP search filter (RFC 4515). */
export function escapeLdapFilter(value: string): string {
  return value.replace(/[\\*()\0]/g, (character) => ESCAPES[character]);
}
