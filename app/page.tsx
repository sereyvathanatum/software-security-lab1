export default function Home() {
  return (
    <div className="space-y-4">
      <h1 className="text-3xl font-bold">Session 5 — Broken Authentication Lab</h1>
      <p>OWASP A01 (2021: A07) hands-on. Read the README and complete each lab.</p>
      <ul className="list-disc pl-6 text-slate-700">
        <li>Demo accounts: <code>alice/password</code>, <code>bob/letmein</code>, <code>admin/admin123</code></li>
        <li>10 baked-in vulnerabilities. Exploit, then patch.</li>
      </ul>
      <p className="text-sm text-red-700">
        Never run this on a public network or with real data.
      </p>
    </div>
  );
}
