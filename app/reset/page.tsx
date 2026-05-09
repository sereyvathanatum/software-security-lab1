"use client";
import { useState } from "react";

export default function ResetPage() {
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [newPw, setNewPw] = useState("");
  const [out, setOut] = useState<string>("");

  async function requestToken() {
    const r = await fetch(`/api/reset?email=${encodeURIComponent(email)}`);
    const d = await r.json();
    setToken(d.token ?? "");
    setOut(JSON.stringify(d, null, 2));
  }

  async function submit() {
    const r = await fetch("/api/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, newPassword: newPw }),
    });
    setOut(JSON.stringify(await r.json(), null, 2));
  }

  return (
    <div className="space-y-3 max-w-md">
      <h1 className="text-2xl font-bold">Password Reset</h1>
      <input className="border p-2 w-full" placeholder="email"
        value={email} onChange={e => setEmail(e.target.value)} />
      <button onClick={requestToken} className="bg-slate-700 text-white px-3 py-1 rounded">
        Get reset token
      </button>
      <input className="border p-2 w-full" placeholder="token"
        value={token} onChange={e => setToken(e.target.value)} />
      <input className="border p-2 w-full" placeholder="new password"
        value={newPw} onChange={e => setNewPw(e.target.value)} />
      <button onClick={submit} className="bg-blue-600 text-white px-3 py-1 rounded">
        Reset password
      </button>
      <pre className="bg-black text-green-400 text-xs p-2">{out}</pre>
    </div>
  );
}
