"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";

export default function LoginPage() {
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const r = useRouter();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: u, password: p }),
    });
    const data = await res.json();
    if (!res.ok) { setErr(data.error); return; }
    r.push("/dashboard");
  }

  return (
    <form onSubmit={submit} className="space-y-3 max-w-sm">
      <h1 className="text-2xl font-bold">Login</h1>
      <input className="border p-2 w-full" placeholder="username"
        value={u} onChange={e => setU(e.target.value)} />
      <input className="border p-2 w-full" placeholder="password" type="password"
        value={p} onChange={e => setP(e.target.value)} />
      <button className="bg-blue-600 text-white px-4 py-2 rounded">Sign in</button>
      {err && <p className="text-red-600 text-sm">{err}</p>}
    </form>
  );
}
