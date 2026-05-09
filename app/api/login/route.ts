// VULN #2: no rate limit. Burn through password lists at full speed.
// VULN #6: distinct errors leak whether username exists.
// VULN #7: reuses session creation without rotation policy.
import { NextRequest, NextResponse } from "next/server";
import { verifyCredentials } from "@/lib/auth";
import { createSession } from "@/lib/session";

export async function POST(req: NextRequest) {
  const { username, password } = await req.json();
  const result = await verifyCredentials(username, password);

  if (result.kind === "no-such-user") {
    return NextResponse.json({ error: "user not found" }, { status: 401 }); // VULN #6
  }
  if (result.kind === "wrong-password") {
    return NextResponse.json({ error: "wrong password" }, { status: 401 }); // VULN #6
  }

  await createSession(result.userId);
  return NextResponse.json({ ok: true });
}
