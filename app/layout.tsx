import "./globals.css";
import Link from "next/link";

export const metadata = { title: "Ses5 — Broken Auth Demo" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-slate-50 text-slate-900">
        <div className="bg-red-700 text-white text-center py-1 text-sm font-bold">
          ⚠ INTENTIONALLY VULNERABLE APP — DO NOT DEPLOY. EDUCATIONAL USE ONLY.
        </div>
        <nav className="bg-white border-b px-6 py-3 flex gap-4">
          <Link href="/" className="font-bold">Ses5 Demo</Link>
          <Link href="/login">Login</Link>
          <Link href="/register">Register</Link>
          <Link href="/reset">Reset</Link>
          <Link href="/dashboard">Dashboard</Link>
          <Link href="/admin">Admin</Link>
        </nav>
        <main className="max-w-2xl mx-auto p-6">{children}</main>
      </body>
    </html>
  );
}
