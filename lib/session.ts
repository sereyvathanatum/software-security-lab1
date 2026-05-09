// VULNERABLE session management.
// VULN #3: predictable session id (Date.now + userId, base64).
// VULN #5: cookie missing HttpOnly / Secure / SameSite.
// VULN #7: no expiry, no rotation on login.
import { cookies } from "next/headers";
import { db } from "./db";

export const SESSION_COOKIE = "sid";

export function makeSessionId(userId: number): string {
  // VULN #3: trivially predictable. Attacker who knows roughly when victim
  // logged in + their userId can brute-force this in seconds.
  const raw = `${userId}.${Date.now()}`;
  return Buffer.from(raw).toString("base64");
}

export async function createSession(userId: number): Promise<string> {
  const sid = makeSessionId(userId);
  await db.session.create({ data: { id: sid, userId } });
  // VULN #5: no HttpOnly, no Secure, no SameSite. JS can read it.
  cookies().set(SESSION_COOKIE, sid, { path: "/" });
  return sid;
}

export async function getSessionUser() {
  // VULN #4 helper: also allow ?sid= via API query (set elsewhere).
  const sid = cookies().get(SESSION_COOKIE)?.value;
  if (!sid) return null;
  const session = await db.session.findUnique({
    where: { id: sid },
    include: { user: true },
  });
  return session?.user ?? null;
}

export async function destroySession() {
  const sid = cookies().get(SESSION_COOKIE)?.value;
  if (sid) {
    // VULN #7: we delete this row, but the cookie value could be reused if
    // attacker captured it earlier (no rotation, predictable space).
    await db.session.deleteMany({ where: { id: sid } });
  }
  cookies().delete(SESSION_COOKIE);
}
