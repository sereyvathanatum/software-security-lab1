"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";

export default function RegisterPage() {
  const [u, setU] = useState("");
  const [e, setE] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const r = useRouter();

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    setErr(null);
    const res = await fetch("/api/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: u, email: e, password: p }),
    });
    const data = await res.json();
    if (!res.ok) { setErr(data.error); return; }
    r.push("/login");
  }

  return (
    <form onSubmit={submit} className="space-y-3 max-w-sm">
      <h1 className="text-2xl font-bold">Register</h1>
      <input className="border p-2 w-full" placeholder="username"
        value={u} onChange={ev => setU(ev.target.value)} />
      <input className="border p-2 w-full" placeholder="email"
        value={e} onChange={ev => setE(ev.target.value)} />
      <input className="border p-2 w-full" placeholder="password (no rules!)" type="password"
        value={p} onChange={ev => setP(ev.target.value)} />
      <button className="bg-blue-600 text-white px-4 py-2 rounded">Create account</button>
      {err && <p className="text-red-600 text-sm">{err}</p>}
    </form>
  );
}
