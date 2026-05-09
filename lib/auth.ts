// VULNERABLE auth helpers.
// VULN #1: passwords compared in plaintext.
// VULN #6: distinguishable error messages enable username enumeration.
// VULN #8: no password policy (caller can register "a").
import { db } from "./db";

export type AuthError =
  | { kind: "no-such-user" }
  | { kind: "wrong-password" }
  | { kind: "ok"; userId: number };

export async function verifyCredentials(
  username: string,
  password: string,
): Promise<AuthError> {
  const u = await db.user.findUnique({ where: { username } });
  if (!u) return { kind: "no-such-user" };       // VULN #6
  if (u.password !== password) return { kind: "wrong-password" }; // VULN #1 + #6
  return { kind: "ok", userId: u.id };
}

// VULN #9: reset token = base64(email). Trivially forgeable.
export function makeResetToken(email: string): string {
  return Buffer.from(email).toString("base64");
}
export function parseResetToken(token: string): string | null {
  try {
    return Buffer.from(token, "base64").toString("utf8");
  } catch {
    return null;
  }
}
