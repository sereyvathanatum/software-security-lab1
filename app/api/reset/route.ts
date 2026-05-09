// VULN #9: reset token = base64(email). Anyone can mint one.
// VULN #1: stores new password as plaintext.
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/lib/db";
import { makeResetToken, parseResetToken } from "@/lib/auth";

// Step 1: request reset. Returns token so the lab is self-contained
// (no email server). VULN: token is shown to caller AND derivable by anyone.
export async function GET(req: NextRequest) {
  const email = req.nextUrl.searchParams.get("email");
  if (!email) return NextResponse.json({ error: "missing email" }, { status: 400 });
  const token = makeResetToken(email);
  console.log(`[reset] token for ${email}: ${token}`);
  return NextResponse.json({ token, hint: "in real apps this goes via email only" });
}

// Step 2: submit token + new password.
export async function POST(req: NextRequest) {
  const { token, newPassword } = await req.json();
  const email = parseResetToken(token);
  if (!email) return NextResponse.json({ error: "bad token" }, { status: 400 });
  const u = await db.user.findUnique({ where: { email } });
  if (!u) return NextResponse.json({ error: "no such email" }, { status: 404 });
  await db.user.update({ where: { id: u.id }, data: { password: newPassword } }); // VULN #1
  return NextResponse.json({ ok: true });
}
