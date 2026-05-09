"use client";
import { useEffect, useState } from "react";

export default function Admin() {
  const [me, setMe] = useState<any>(null);
  useEffect(() => {
    fetch("/api/me").then(async r => setMe(await r.json()));
  }, []);
  if (!me) return <p>Loading...</p>;
  if (me.error) return <p className="text-red-600">Login first.</p>;

  // VULN bonus: client-side role check only. Even non-admins can render
  // this if they bypass the redirect (the API still gates real data, but
  // exposing the panel UI shape is itself a leak).
  return (
    <div className="space-y-3">
      <h1 className="text-2xl font-bold">Admin Panel</h1>
      <p>Hello {me.username} ({me.role}).</p>
      {me.role === "admin" ? (
        <pre className="bg-black text-green-400 p-3">FLAG{`{admin_panel_compromised}`}</pre>
      ) : (
        <p className="text-red-600">You are not an admin.</p>
      )}
    </div>
  );
}
