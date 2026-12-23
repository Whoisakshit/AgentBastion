import { useEffect, useState } from "react";
import { CheckCircle2, XCircle, Clock, RefreshCw, PlusCircle } from "lucide-react";
import { api } from "../api";
import type { ApprovalRequest } from "../types";

interface Props {
  onPendingChanged: (count: number) => void;
}

export function ApprovalsView({ onPendingChanged }: Props) {
  const [items, setItems] = useState<ApprovalRequest[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.listApprovals(statusFilter || undefined);
      setItems(res.approvals);
      onPendingChanged(res.pending_count);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [statusFilter]);

  const handleResolve = async (id: string, action: "approve" | "deny") => {
    await api.resolveApproval(id, action, notes[id] ?? "");
    await load();
  };

  const handleDemo = async () => {
    await api.simulateApproval({
      tool_name: "db__export_table",
      arguments: { table: "customers" },
      reason: "Policy requires human approval before exporting sensitive PII table.",
    });
    await load();
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-borderSubtle bg-panel p-4">
        <div className="flex items-center gap-3">
          <div>
            <h3 className="text-base font-semibold text-white">Human-in-the-Loop Approvals</h3>
            <p className="text-xs text-slate-400">
              High-risk `require_approval` calls pause here until a reviewer approves or denies. Decisions are logged to the SHA-256 audit chain.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All statuses</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="denied">Denied</option>
          </select>
          <button
            onClick={handleDemo}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
          >
            <PlusCircle className="h-3.5 w-3.5" /> Simulate Request
          </button>
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-panelAlt px-3 py-2 text-xs text-slate-200"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {items.length === 0 ? (
        <div className="rounded-xl border border-dashed border-borderSubtle bg-panel/60 p-12 text-center">
          <Clock className="mx-auto h-8 w-8 text-slate-500" />
          <p className="mt-3 text-sm text-slate-300">No approval requests in queue.</p>
          <p className="mt-1 text-xs text-slate-500">
            Click <strong className="text-amber-300">Simulate Request</strong> above or trigger a{" "}
            <code>require_approval</code> tool in the <strong>Playground</strong> tab.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div
              key={item.id}
              className={`rounded-xl border p-4 ${
                item.status === "pending"
                  ? "border-amber-500/45 bg-amber-950/15"
                  : item.status === "approved"
                  ? "border-emerald-500/35 bg-emerald-950/10"
                  : "border-rose-500/35 bg-rose-950/10"
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-bold text-white">{item.tool_name}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {item.id}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                        item.status === "pending"
                          ? "bg-amber-500/20 text-amber-300"
                          : item.status === "approved"
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "bg-rose-500/20 text-rose-300"
                      }`}
                    >
                      {item.status}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">
                    session: <code>{item.session_id}</code> · policy: <code>{item.policy_name}</code> · risk:{" "}
                    <span className="font-mono text-rose-300">{item.risk_level}</span>
                  </p>
                </div>

                <span className="font-mono text-[11px] text-slate-500">
                  {new Date(item.created_at).toLocaleString()}
                </span>
              </div>

              <pre className="mt-3 overflow-x-auto rounded-lg bg-obsidian p-2.5 font-mono text-[11px] text-slate-300">
                {JSON.stringify(item.arguments, null, 2)}
              </pre>

              {item.reasons.length > 0 && (
                <p className="mt-2 text-xs text-amber-200">↳ {item.reasons.join(" · ")}</p>
              )}

              {item.taint_tags.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {item.taint_tags.map((t) => (
                    <span
                      key={t}
                      className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] text-rose-300"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              )}

              {item.status === "pending" ? (
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <input
                    value={notes[item.id] ?? ""}
                    onChange={(e) => setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))}
                    placeholder="Optional reviewer note..."
                    className="flex-1 min-w-[200px] rounded-lg border border-borderSubtle bg-obsidian px-3 py-1.5 text-xs text-slate-100"
                  />
                  <button
                    onClick={() => handleResolve(item.id, "approve")}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" /> Approve Once
                  </button>
                  <button
                    onClick={() => handleResolve(item.id, "deny")}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500/90 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-400"
                  >
                    <XCircle className="h-3.5 w-3.5" /> Deny
                  </button>
                </div>
              ) : (
                item.execution_preview && (
                  <p className="mt-2 text-xs text-slate-300">{item.execution_preview}</p>
                )
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
