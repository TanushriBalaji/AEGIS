"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

import { useAuth } from "@/lib/auth/auth-context";
import { useIncidentStream } from "@/lib/ws/incident-stream-context";
import type { StreamConnectionStatus } from "@/lib/ws/incident-stream";

export type StreamStatus = StreamConnectionStatus;

const NAV_ITEMS = [
  { href: "/", label: "Overview" },
  { href: "/incidents", label: "Incidents" },
  { href: "/investigations", label: "Investigations" },
  { href: "/repositories", label: "Repositories" },
  { href: "/services", label: "Services" },
  { href: "/rules", label: "Rules" },
  { href: "/telemetry", label: "Live Telemetry" },
] as const;

function statusBadge(status: StreamStatus): { label: string; dotClass: string } {
  switch (status) {
    case "connected":
      return { label: "Live: Connected", dotClass: "bg-emerald-500" };
    case "connecting":
      return { label: "Live: Connecting", dotClass: "bg-amber-500" };
    case "reconnecting":
      return { label: "Live: Reconnecting", dotClass: "bg-amber-500" };
    case "disconnected":
      return { label: "Live: Disconnected", dotClass: "bg-rose-500" };
    default:
      return { label: "Live: Standby", dotClass: "bg-slate-400" };
  }
}

export function AppShell({
  children,
  streamStatus,
}: {
  children: ReactNode;
  streamStatus?: StreamStatus;
}) {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const { status: liveStatus } = useIncidentStream();
  const badge = statusBadge(streamStatus ?? liveStatus);

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-slate-800 dark:bg-slate-900/95">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-6">
            <Link
              href="/"
              className="flex items-center gap-2 text-base font-bold tracking-tight text-slate-900 dark:text-white"
            >
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-sky-600 text-xs font-extrabold text-white">
                AE
              </span>
              <span>AEGIS</span>
            </Link>

            <nav aria-label="Main navigation" className="flex flex-wrap items-center gap-1">
              {NAV_ITEMS.map((item) => {
                const active =
                  item.href === "/"
                    ? pathname === "/"
                    : pathname === item.href || pathname.startsWith(`${item.href}/`);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    aria-current={active ? "page" : undefined}
                    className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-sky-500 ${
                      active
                        ? "bg-sky-50 text-sky-700 dark:bg-sky-950/60 dark:text-sky-300"
                        : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            <span
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              aria-live="polite"
            >
              <span className={`h-2 w-2 rounded-full ${badge.dotClass}`} aria-hidden="true" />
              <span>{badge.label}</span>
            </span>

            {user ? (
              <div className="flex items-center gap-2 border-l border-slate-200 pl-3 dark:border-slate-700">
                <div className="hidden text-right sm:block">
                  <p className="max-w-[200px] truncate text-xs font-medium text-slate-900 dark:text-slate-100">
                    {user.email}
                  </p>
                </div>
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
                    user.role === "admin"
                      ? "bg-purple-100 text-purple-800 dark:bg-purple-900/50 dark:text-purple-200"
                      : "bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-200"
                  }`}
                >
                  {user.role}
                </span>
                <button
                  type="button"
                  onClick={logout}
                  className="rounded-md border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500 dark:border-slate-600 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  Sign out
                </button>
              </div>
            ) : null}
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
        {children}
      </main>
    </div>
  );
}
