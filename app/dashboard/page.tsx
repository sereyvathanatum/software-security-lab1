"use client";
import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";

export default function Dashboard() {
  const [me, setMe] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const params = useSearchParams();

  useEffect(() => {
    // VULN #4: pass sid via query string if present.
    const sid = params.get("sid");
    const url = sid ? `/api/me?sid=${encodeURIComponent(sid)}` : "/api/me";
    fetch(url).then(async r => {
      const d = await r.json();
      if (!r.ok) setErr(d.error); else setMe(d);
    });
  }, [params]);

  async function logout() {
    await fetch("/api/logout", { method: "POST" });
    location.href = "/login";
  }

  if (err) return <p className="text-red-600">Not logged in: {err}</p>;
  if (!me) return <p>Loading...</p>;

  return (
    <div className="space-y-3">
      <h1 className="text-2xl font-bold">Welcome, {me.username}</h1>
      <p>Email: {me.email}</p>
      <p>Role: <code>{me.role}</code></p>
      <div className="bg-yellow-100 border p-3">
        <p className="font-bold">Your private note:</p>
        <p>{me.note}</p>
      </div>
      <button onClick={logout} className="bg-slate-700 text-white px-3 py-1 rounded">
        Logout
      </button>
      <p className="text-xs text-slate-500">
        Tip: read your session id with <code>document.cookie</code> in DevTools console.
      </p>
    </div>
  );
}
