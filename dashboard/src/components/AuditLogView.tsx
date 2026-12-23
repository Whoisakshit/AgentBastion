import { useEffect, useState } from "react";
import { RefreshCw, ShieldCheck, ShieldAlert, Search } from "lucide-react";
import { api } from "../api";
import type { AuditEvent } from "../types";

export function AuditLogView() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [decision, setDecision] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(false);
  const [integrity, setIntegrity] = useState<{
    valid: boolean;
    checked: number;
    broken_at: string | null;
    reason: string | null;
  } | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [evRes, verRes] = await Promise.all([
        api.auditEvents({ decision: decision || undefined, search: search || undefined, limit: 150 }),
        api.verifyAudit(),
      ]);
      setEvents(evRes.events);
      setIntegrity(verRes);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [decision]);

  const decisionBadge = (d: string) => {
    if (d === "allow") return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    if (d === "quarantine") return "bg-purple-500/20 text-purple-300 border-purple-500/40";
    if (d === "require_approval") return "bg-amber-500/15 text-amber-300 border-amber-500/35";
    return "bg-rose-500/15 text-rose-300 border-rose-500/35";
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-borderSubtle bg-panel p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && load()}
              placeholder="Search tool, reason, taint..."
              className="w-64 rounded-lg border border-borderSubtle bg-obsidian py-2 pl-8 pr-3 text-xs text-slate-100 outline-none focus:border-emerald-500"
            />
          </div>
          <select
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
            className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All decisions</option>
            <option value="allow">allow</option>
            <option value="deny">deny</option>
            <option value="quarantine">quarantine</option>
            <option value="require_approval">require_approval</option>
          </select>
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-panelAlt px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {integrity && (
          <div
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium ${
              integrity.valid
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-rose-500/40 bg-rose-500/15 text-rose-300"
            }`}
          >
            {integrity.valid ? (
              <ShieldCheck className="h-4 w-4" />
            ) : (
              <ShieldAlert className="h-4 w-4" />
            )}
            {integrity.valid
              ? `Hash chain verified (${integrity.checked} entries)`
              : `Chain broken at ${integrity.broken_at}`}
          </div>
        )}
      </div>

      <div className="overflow-hidden rounded-xl border border-borderSubtle bg-panel">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian/60 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Tool</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Taint Tags</th>
                <th className="px-4 py-3">Reasons / Matched Rules</th>
                <th className="px-4 py-3">Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/50">
              {events.map((ev) => (
                <tr key={ev.id} className="align-top hover:bg-panelAlt/40">
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-mono font-semibold text-sky-300">{ev.tool_name}</div>
                    <div className="font-mono text-[10px] text-slate-500">{ev.session_id}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <span className={`inline-block rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${decisionBadge(ev.decision)}`}>
                      {ev.decision}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                    {ev.risk_score} <span className="text-slate-500">({ev.risk_level})</span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {ev.taint_tags.length === 0 ? (
                        <span className="text-slate-600">—</span>
                      ) : (
                        ev.taint_tags.map((t) => (
                          <span
                            key={t}
                            className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                              t === "injection_detected" || t === "secret" || t === "pii"
                                ? "bg-rose-500/20 text-rose-300"
                                : "bg-amber-500/15 text-amber-300"
                            }`}
                          >
                            {t}
                          </span>
                        ))
                      )}
                    </div>
                  </td>
                  <td className="max-w-sm px-4 py-2.5 text-[11px] text-slate-300">
                    {ev.reasons.length ? ev.reasons.join(" · ") : <span className="text-slate-500">Policy allowed</span>}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[10px] text-slate-500">
                    {ev.entry_hash.slice(0, 10)}…
                  </td>
                </tr>
              ))}
              {events.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                    No audit events match your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
