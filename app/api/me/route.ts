// VULN #4: also accepts ?sid= in query string. Session id leaks via
// referrer headers, browser history, server logs.
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/lib/db";
import { getSessionUser, SESSION_COOKIE } from "@/lib/session";
import { cookies } from "next/headers";

export async function GET(req: NextRequest) {
  const querySid = req.nextUrl.searchParams.get("sid");
  if (querySid) {
    // VULN #4: query-string session takeover.
    cookies().set(SESSION_COOKIE, querySid, { path: "/" });
  }
  const user = await getSessionUser();
  if (!user) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  const note = await db.note.findFirst({ where: { userId: user.id } });
  return NextResponse.json({
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
    note: note?.content,
  });
}
