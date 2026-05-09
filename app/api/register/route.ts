// VULN #1: stores plaintext password.
// VULN #8: no password policy.
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function POST(req: NextRequest) {
  const { username, email, password } = await req.json();
  if (!username || !email || !password) {
    return NextResponse.json({ error: "missing fields" }, { status: 400 });
  }
  try {
    const u = await db.user.create({
      data: { username, email, password, role: "user" }, // VULN #1 plaintext
    });
    await db.note.create({
      data: { userId: u.id, content: `Welcome ${username}, your private note.` },
    });
    return NextResponse.json({ ok: true, id: u.id });
  } catch (e: any) {
    return NextResponse.json({ error: e.message }, { status: 400 });
  }
}
