"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { RepositoryIndexStatusBadge } from "@/components/investigation-badges";
import { ProtectedRoute } from "@/components/protected-route";
import { Timestamp } from "@/components/timestamp";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  RepositoryIndexStatusResponse,
  RepositoryView,
} from "@/lib/api/types";
import { useAuth } from "@/lib/auth/auth-context";

const ALLOWLIST_REPO_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

function shortHash(value: string | null): string {
  if (!value) return "—";
  return value.length > 7 ? value.slice(0, 7) : value;
}

function RepositoriesContent() {
  const { isAdmin } = useAuth();

  const [repos, setRepos] = useState<RepositoryView[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [confirmReindexRepo, setConfirmReindexRepo] = useState<RepositoryView | null>(null);
  const [reindexBusyId, setReindexBusyId] = useState<number | null>(null);
  const [reindexNotice, setReindexNotice] = useState<string | null>(null);
  const [reindexError, setReindexError] = useState<string | null>(null);
  const [pollingStatusByRepo, setPollingStatusByRepo] = useState<
    Record<number, RepositoryIndexStatusResponse>
  >({});

  const [regName, setRegName] = useState("");
  const [regBranch, setRegBranch] = useState("main");
  const [regBusy, setRegBusy] = useState(false);
  const [regError, setRegError] = useState<string | null>(null);
  const [regNotice, setRegNotice] = useState<string | null>(null);

  const pollTimersRef = useRef<Map<number, ReturnType<typeof setTimeout>>>(new Map());
  const mountedRef = useRef(true);

  const loadRepositories = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const page = await apiClient.listRepositories(50, 0, signal);
      if (!signal?.aborted) {
        setRepos(page.items);
        setTotal(page.total);
      }
    } catch (err: unknown) {
      if (signal?.aborted) return;
      setError(
        err instanceof ApiError ? err.message : "Failed to load repositories."
      );
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    const controller = new AbortController();
    void loadRepositories(controller.signal);
    const timers = pollTimersRef.current;
    return () => {
      mountedRef.current = false;
      controller.abort();
      for (const timer of timers.values()) {
        clearTimeout(timer);
      }
      timers.clear();
    };
  }, [loadRepositories]);

  const pollIndexStatus = useCallback(
    (repoId: number, attemptsLeft = 20) => {
      const existing = pollTimersRef.current.get(repoId);
      if (existing) clearTimeout(existing);

      const timer = setTimeout(async () => {
        if (!mountedRef.current) return;
        try {
          const st = await apiClient.getRepositoryIndexStatus(repoId);
          if (!mountedRef.current) return;
          setPollingStatusByRepo((prev) => ({ ...prev, [repoId]: st }));
          const runStatus = st.latest_run?.status;
          const isTerminal =
            runStatus === "COMPLETED" ||
            runStatus === "FAILED" ||
            (st.index_status !== "INDEXING" && runStatus !== "QUEUED" && runStatus !== "RUNNING");
          if (isTerminal || attemptsLeft <= 1) {
            pollTimersRef.current.delete(repoId);
            void loadRepositories();
            return;
          }
          pollIndexStatus(repoId, attemptsLeft - 1);
        } catch {
          pollTimersRef.current.delete(repoId);
        }
      }, 2_000);
      pollTimersRef.current.set(repoId, timer);
    },
    [loadRepositories]
  );

  async function handleConfirmReindex() {
    if (!confirmReindexRepo || reindexBusyId !== null) return;
    const target = confirmReindexRepo;
    setReindexBusyId(target.id);
    setReindexError(null);
    setReindexNotice(null);
    try {
      const res = await apiClient.triggerRepositoryIndex(target.id);
      setConfirmReindexRepo(null);
      setReindexNotice(
        `Index run #${res.index_run_id} queued for '${target.name}' (commit ${shortHash(res.commit_hash)}). Polling status...`
      );
      pollIndexStatus(target.id);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setReindexError("Permission denied (403): admin role required to trigger re-indexing.");
        } else if (err.status === 429) {
          setReindexError(
            `Rate limit exceeded (429).${err.retryAfterSeconds ? ` Retry after ${err.retryAfterSeconds}s.` : ""}`
          );
        } else {
          setReindexError(err.message);
        }
      } else {
        setReindexError("Failed to trigger repository indexing.");
      }
    } finally {
      setReindexBusyId(null);
    }
  }

  async function handleRegisterRepo(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!isAdmin || regBusy) return;
    setRegError(null);
    setRegNotice(null);

    const cleanedName = regName.trim();
    const cleanedBranch = regBranch.trim() || "main";
    if (
      !cleanedName ||
      cleanedName.includes("..") ||
      cleanedName.includes("/") ||
      cleanedName.includes("\\") ||
      !ALLOWLIST_REPO_NAME_RE.test(cleanedName)
    ) {
      setRegError(
        "Repository name must be a single allowlisted directory name (letters, digits, '.', '_', '-') with no path separators."
      );
      return;
    }

    setRegBusy(true);
    try {
      const created = await apiClient.registerRepository({
        name: cleanedName,
        default_branch: cleanedBranch,
      });
      setRegName("");
      setRegNotice(`Registered allowlisted repository '${created.name}' (#${created.id}).`);
      void loadRepositories();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setRegError(err.message);
      } else {
        setRegError("Failed to register repository.");
      }
    } finally {
      setRegBusy(false);
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Repositories
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Read-only local Git repositories allowlisted for Phase 4 code intelligence and RAG
              indexing. {isAdmin ? "Admins can register allowlisted names and trigger re-indexing." : "Read-only view for analysts."}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadRepositories()}
            disabled={loading}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>

        {error ? (
          <div
            role="alert"
            className="rounded-md border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
          >
            {error}
          </div>
        ) : null}

        {reindexNotice ? (
          <div
            role="status"
            className="rounded-md border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
          >
            {reindexNotice}
          </div>
        ) : null}

        {reindexError ? (
          <div
            role="alert"
            className="rounded-md border border-rose-300 bg-rose-50 px-4 py-2.5 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
          >
            {reindexError}
          </div>
        ) : null}

        {/* Re-index confirmation dialog (Admin only) */}
        {isAdmin && confirmReindexRepo ? (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm repository re-index"
            className="rounded-lg border border-sky-300 bg-sky-50 p-4 dark:border-sky-800 dark:bg-sky-950/50"
          >
            <p className="text-sm font-semibold text-sky-950 dark:text-sky-100">
              Trigger incremental re-index for &ldquo;{confirmReindexRepo.name}&rdquo;?
            </p>
            <p className="mt-1 text-xs text-sky-900 dark:text-sky-200">
              Indexing runs asynchronously in read-only mode over allowlisted source files.
            </p>
            <div className="mt-3 flex items-center gap-2">
              <button
                type="button"
                disabled={reindexBusyId !== null}
                onClick={() => void handleConfirmReindex()}
                className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
              >
                {reindexBusyId !== null ? "Queuing..." : "Confirm Re-index"}
              </button>
              <button
                type="button"
                disabled={reindexBusyId !== null}
                onClick={() => setConfirmReindexRepo(null)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                Cancel
              </button>
            </div>
          </div>
        ) : null}

        {/* Repository table */}
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-950 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Repository</th>
                <th className="px-4 py-3">Index Status</th>
                <th className="px-4 py-3">Indexed Commit</th>
                <th className="px-4 py-3">Languages</th>
                <th className="px-4 py-3">Last Indexed</th>
                <th className="px-4 py-3">Last Error</th>
                {isAdmin ? <th className="px-4 py-3">Admin Actions</th> : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading && repos.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 7 : 6} className="px-4 py-8 text-center text-slate-500">
                    Loading repositories...
                  </td>
                </tr>
              ) : repos.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 7 : 6} className="px-4 py-8 text-center text-slate-500">
                    No repositories registered yet.
                  </td>
                </tr>
              ) : (
                repos.map((repo) => {
                  const liveStatus = pollingStatusByRepo[repo.id];
                  const effectiveStatus = liveStatus?.index_status ?? repo.index_status;
                  const effectiveCommit = liveStatus?.indexed_commit ?? repo.indexed_commit;
                  const effectiveError = liveStatus?.last_error_class ?? repo.last_error_class;
                  return (
                    <tr key={repo.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                      <td className="whitespace-nowrap px-4 py-3">
                        <p className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                          {repo.name}
                        </p>
                        <p className="text-xs text-slate-500">
                          {repo.provider} · branch {repo.default_branch}
                        </p>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <RepositoryIndexStatusBadge status={effectiveStatus} />
                        {liveStatus?.latest_run ? (
                          <p className="mt-1 font-mono text-[11px] text-slate-500">
                            Run #{liveStatus.latest_run.id}: {liveStatus.latest_run.status}
                          </p>
                        ) : null}
                      </td>
                      <td
                        className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-800 dark:text-slate-200"
                        title={effectiveCommit ?? undefined}
                      >
                        {shortHash(effectiveCommit)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
                        {repo.languages.length > 0 ? repo.languages.join(", ") : "—"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                        {repo.last_indexed_at ? <Timestamp value={repo.last_indexed_at} /> : "—"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-rose-700 dark:text-rose-400">
                        {effectiveError ?? "—"}
                      </td>
                      {isAdmin ? (
                        <td className="whitespace-nowrap px-4 py-3">
                          <button
                            type="button"
                            disabled={reindexBusyId === repo.id}
                            onClick={() => {
                              setReindexError(null);
                              setConfirmReindexRepo(repo);
                            }}
                            className="rounded-md border border-sky-300 bg-sky-50 px-2.5 py-1 text-xs font-semibold text-sky-800 hover:bg-sky-100 disabled:opacity-50 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-200"
                          >
                            Re-index
                          </button>
                        </td>
                      ) : null}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <p className="text-xs text-slate-500">Showing {repos.length} of {total} repository(ies).</p>

        {/* Admin-only allowlisted repository registration form */}
        {isAdmin ? (
          <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Register Allowlisted Repository (Admin)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Enter a single allowlisted directory name under <code>/repos</code> (no paths or
              traversal sequences).
            </p>
            <form
              onSubmit={(e) => void handleRegisterRepo(e)}
              className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3"
            >
              <div>
                <label
                  htmlFor="repo-name-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Allowlisted Name
                </label>
                <input
                  id="repo-name-input"
                  type="text"
                  placeholder="e.g. demo-shop"
                  value={regName}
                  onChange={(e) => setRegName(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label
                  htmlFor="repo-branch-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Default Branch
                </label>
                <input
                  id="repo-branch-input"
                  type="text"
                  value={regBranch}
                  onChange={(e) => setRegBranch(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div className="flex items-end">
                <button
                  type="submit"
                  disabled={regBusy}
                  className="rounded-md bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-700 disabled:opacity-50"
                >
                  {regBusy ? "Registering..." : "Register Repository"}
                </button>
              </div>
            </form>
            {regError ? (
              <div
                role="alert"
                className="mt-3 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
              >
                {regError}
              </div>
            ) : null}
            {regNotice ? (
              <div
                role="status"
                className="mt-3 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
              >
                {regNotice}
              </div>
            ) : null}
          </section>
        ) : null}
      </div>
    </AppShell>
  );
}

export default function RepositoriesPage() {
  return (
    <ProtectedRoute>
      <RepositoriesContent />
    </ProtectedRoute>
  );
}
