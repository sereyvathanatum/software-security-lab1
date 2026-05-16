# Instructor solutions — Session 5

> Do **not** distribute to students before the lab. Reference patches per lab.

Each section shows the minimal correct fix. There are many valid alternatives; accept any that defeats the demonstrated exploit.

---

## Lab 1 — Plaintext passwords

`lib/auth.ts`

```ts
import bcrypt from "bcrypt";
import { db } from "./db";

export async function verifyCredentials(username: string, password: string) {
  const u = await db.user.findUnique({ where: { username } });
  if (!u) {
    // Lab 6: dummy compare so timing matches.
    // 60-char placeholder; bcrypt.compare returns false but burns the same CPU.
    await bcrypt.compare(password, "$2b$12$" + "x".repeat(53));
    return { kind: "invalid" as const };
  }
  const ok = await bcrypt.compare(password, u.password);
  return ok ? { kind: "ok" as const, userId: u.id } : { kind: "invalid" as const };
}
```

`api/register/route.ts`

```ts
import bcrypt from "bcrypt";
const hashed = await bcrypt.hash(password, 12);
const u = await db.user.create({ data: { username, email, password: hashed, role: "user" } });
```

`prisma/seed.ts` — wrap each user `password` in `await bcrypt.hash(p, 12)` before insert.

---

## Lab 2 — Rate limiting

`lib/rateLimit.ts` (new)

```ts
const failures = new Map<string, number[]>();
export function blocked(key: string, max: number, windowMs = 60_000) {
  const now = Date.now();
  const arr = (failures.get(key) ?? []).filter(t => now - t < windowMs);
  failures.set(key, arr);
  return arr.length >= max;
}
export function recordFailure(key: string) {
  failures.get(key)!.push(Date.now());
}
```

`api/login/route.ts`

```ts
import { blocked, recordFailure } from "@/lib/rateLimit";

const ip = req.headers.get("x-forwarded-for")?.split(",")[0] ?? "local";
// Strict per-user, looser per-IP. alice's seed pw is line 2 of the wordlist,
// so anything looser than "1 wrong guess = pause" lets the stuffing exploit
// succeed on attempt 2.
if (blocked(`login:ip:${ip}`, 5) || blocked(`login:user:${username}`, 1)) {
  return NextResponse.json({ error: "too many attempts" }, { status: 429 });
}

// after verifyCredentials, on every non-ok branch:
recordFailure(`login:ip:${ip}`);
recordFailure(`login:user:${username}`);
```

For production: `@upstash/ratelimit` + Redis, and escalate to CAPTCHA before hard-blocking so a real user with a typo doesn't get locked out. The in-memory Map here resets on server restart (fine for dev).

---

## Lab 3 — Random session ids

`lib/session.ts`

```ts
import { randomBytes } from "node:crypto";
export function makeSessionId(): string {
  return randomBytes(32).toString("base64url");
}
```

Drop the `userId` argument and all callers pass nothing.

---

## Lab 4 — No sid in URL

`api/me/route.ts` — delete the `querySid` block entirely:

```ts
export async function GET() {
  const user = await getSessionUser();
  if (!user) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  // ...
}
```

`app/dashboard/page.tsx` — remove `useSearchParams` and the `?sid=` branch:

```ts
fetch("/api/me").then(...);
```

---

## Lab 5 — Cookie flags

`lib/session.ts`

```ts
cookies().set(SESSION_COOKIE, sid, {
  path: "/",
  httpOnly: true,
  sameSite: "lax",
  secure: process.env.NODE_ENV === "production",
  maxAge: 60 * 60 * 8,
});
```

---

## Lab 6 — Generic error

`api/login/route.ts`

```ts
const result = await verifyCredentials(username, password);
if (result.kind !== "ok") {
  return NextResponse.json({ error: "invalid credentials" }, { status: 401 });
}
```

Combined with the dummy `bcrypt.compare` in Lab 1's patch, response time also doesn't leak.

---

## Lab 7 — Expiry + rotation

`prisma/schema.prisma`

```prisma
model Session {
  id        String   @id
  userId    Int
  user      User     @relation(fields: [userId], references: [id])
  createdAt DateTime @default(now())
  expiresAt DateTime
}
```

Run `pnpm prisma migrate dev --name session_expiry`.

`lib/session.ts`

```ts
const TTL_MS = 8 * 60 * 60 * 1000;

export async function createSession(userId: number) {
  // Rotate: kill old sessions for this user.
  await db.session.deleteMany({ where: { userId } });
  const sid = makeSessionId();
  const expiresAt = new Date(Date.now() + TTL_MS);
  await db.session.create({ data: { id: sid, userId, expiresAt } });
  cookies().set(SESSION_COOKIE, sid, { /* flags */ maxAge: TTL_MS / 1000 });
  return sid;
}

export async function getSessionUser() {
  const sid = cookies().get(SESSION_COOKIE)?.value;
  if (!sid) return null;
  const s = await db.session.findUnique({ where: { id: sid }, include: { user: true } });
  if (!s) return null;
  if (s.expiresAt < new Date()) {
    await db.session.delete({ where: { id: sid } }).catch(() => {});
    return null;
  }
  return s.user;
}
```

---

## Lab 8 — Password policy

`api/register/route.ts`

```ts
const blocklist = new Set(["password","123456","qwerty","letmein","admin","admin123","iloveyou","monkey","dragon"]);
if (typeof password !== "string" || password.length < 12) {
  return NextResponse.json({ error: "password must be at least 12 characters" }, { status: 400 });
}
if (blocklist.has(password.toLowerCase())) {
  return NextResponse.json({ error: "password too common" }, { status: 400 });
}
```

Optional: integrate `zxcvbn` and require score ≥ 3.

---

## Lab 9 — Real reset tokens

`prisma/schema.prisma`

```prisma
model PasswordReset {
  id        Int      @id @default(autoincrement())
  userId    Int
  user      User     @relation(fields: [userId], references: [id])
  tokenHash String
  expiresAt DateTime
  usedAt    DateTime?
}
```

`api/reset/route.ts`

```ts
import { randomBytes, createHash } from "node:crypto";
import bcrypt from "bcrypt";

export async function GET(req: NextRequest) {
  const email = req.nextUrl.searchParams.get("email") ?? "";
  const u = await db.user.findUnique({ where: { email } });
  // Always 200 OK to avoid enumeration.
  if (u) {
    const raw = randomBytes(32).toString("base64url");
    const tokenHash = createHash("sha256").update(raw).digest("hex");
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
    await db.passwordReset.create({ data: { userId: u.id, tokenHash, expiresAt } });
    console.log(`[reset] (would email) token for ${email}: ${raw}`);
  }
  return NextResponse.json({ ok: true, hint: "if account exists, email sent" });
}

export async function POST(req: NextRequest) {
  const { token, newPassword } = await req.json();
  if (!token || typeof newPassword !== "string" || newPassword.length < 12) {
    return NextResponse.json({ error: "bad request" }, { status: 400 });
  }
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const row = await db.passwordReset.findFirst({
    where: { tokenHash, usedAt: null, expiresAt: { gt: new Date() } },
  });
  if (!row) return NextResponse.json({ error: "invalid or expired" }, { status: 400 });
  await db.$transaction([
    db.passwordReset.update({ where: { id: row.id }, data: { usedAt: new Date() } }),
    db.user.update({ where: { id: row.userId }, data: { password: await bcrypt.hash(newPassword, 12) } }),
    db.session.deleteMany({ where: { userId: row.userId } }), // invalidate sessions
  ]);
  return NextResponse.json({ ok: true });
}
```

---

## Lab 10 — TOTP MFA

`api/mfa/setup/route.ts`

```ts
import speakeasy from "speakeasy";
import qrcode from "qrcode";
export async function POST() {
  const user = await getSessionUser();
  if (!user) return NextResponse.json({ error: "auth" }, { status: 401 });
  const secret = speakeasy.generateSecret({ name: `Ses5 (${user.username})` });
  await db.user.update({ where: { id: user.id }, data: { totpSecret: secret.base32 } });
  const qr = await qrcode.toDataURL(secret.otpauth_url!);
  return NextResponse.json({ qr, secret: secret.base32 });
}
```

`api/login/route.ts` (patch)

```ts
import speakeasy from "speakeasy";
const u = await db.user.findUnique({ where: { username } });
// password check (already hashed) ...
if (u.totpSecret) {
  const ok = speakeasy.totp.verify({
    secret: u.totpSecret, encoding: "base32", token: body.totp ?? "", window: 1,
  });
  if (!ok) return NextResponse.json({ error: "invalid credentials" }, { status: 401 });
}
```

---

## Grading rubric (suggested 100 pts)

| Lab  | Points | Criteria                                           |
|------|--------|----------------------------------------------------|
| 1    | 12     | bcrypt used; seed updated; cost ≥ 10               |
| 2    | 10     | Rate limit triggers; clear 429                     |
| 3    | 10     | `randomBytes`; ≥ 128 bits                          |
| 4    | 6      | `?sid=` removed; sessions cookie-only              |
| 5    | 8      | All 3 cookie flags set                             |
| 6    | 8      | Single error message + status; timing equalized    |
| 7    | 12     | Expiry stored; rotation on login; expired rejected |
| 8    | 6      | Min length + blocklist                             |
| 9    | 14     | Random + hashed + single-use + expiring            |
| 10   | 14     | Working TOTP enroll + verify; recovery codes (+4)  |

---

## Common student pitfalls

- **Hashing on the client** — must be server-side. Client-side only "hashes" don't help; the hash *becomes* the password.
- **Rate limit with no key** — limiting "globally" deny-of-service the legit users. Key by `(ip, username)`.
- **Comparing hashes with `===`** — use `bcrypt.compare` or `crypto.timingSafeEqual`. `===` short-circuits and leaks timing.
- **Returning the reset token in the HTTP response** — defeats the purpose. Print to server log only (in real apps: send by email).
- **Using `Math.random()` for tokens** — not CSPRNG. Always `crypto.randomBytes`.
- **Forgetting to invalidate sessions on password change** — the patch in Lab 9 includes `db.session.deleteMany`. Don't skip it.
