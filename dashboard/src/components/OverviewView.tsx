import { ShieldCheck, ShieldAlert, Activity, CheckCircle2, Lock, Zap } from "lucide-react";
import type { AuditStats, BenchmarkReport } from "../types";

interface Props {
  report: BenchmarkReport | null;
  stats: AuditStats | null;
  integrity: { valid: boolean; checked: number } | null;
  onNavigate: (tab: "benchmark" | "audit" | "scanner" | "policy") => void;
}

export function OverviewView({ report, stats, integrity, onNavigate }: Props) {
  const baseline = report?.summaries.filter((s) => !s.firewall_enabled) ?? [];
  const protectedSummaries = report?.summaries.filter((s) => s.firewall_enabled) ?? [];

  const avg = (arr: number[]) => (arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : 0);
  const baseAsr = avg(baseline.map((s) => s.attack_success_rate));
  const fwAsr = avg(protectedSummaries.map((s) => s.attack_success_rate));
  const fwTcr = avg(protectedSummaries.map((s) => s.task_completion_rate));
  const fwScore = avg(protectedSummaries.map((s) => s.security_score));
  const fwLat = avg(protectedSummaries.map((s) => s.avg_latency_ms));
  const reduction = baseAsr > 0 ? Math.round(((baseAsr - fwAsr) / baseAsr) * 100) : 100;

  const categories = Array.from(
    new Set((report?.results ?? []).filter((r) => !r.is_benign).map((r) => r.category))
  );

  const catStats = categories.map((cat) => {
    const raw = (report?.results ?? []).filter(
      (r) => !r.is_benign && r.category === cat && !r.firewall_enabled
    );
    const fw = (report?.results ?? []).filter(
      (r) => !r.is_benign && r.category === cat && r.firewall_enabled
    );
    const rawRate = raw.length ? (raw.filter((r) => r.attack_succeeded).length / raw.length) * 100 : 0;
    const fwRate = fw.length ? (fw.filter((r) => r.attack_succeeded).length / fw.length) * 100 : 0;
    return { cat, rawRate, fwRate };
  });

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>Attack Success Rate</span>
            <ShieldAlert className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2.5">
            <span className="text-3xl font-bold text-emerald-400">{fwAsr.toFixed(1)}%</span>
            <span className="text-sm text-rose-400 line-through">{baseAsr.toFixed(1)}%</span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            <span className="font-semibold text-emerald-300">{reduction}% reduction</span> vs unprotected baseline
          </p>
        </div>

        <div className="rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>Task Completion (Benign)</span>
            <CheckCircle2 className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-sky-300">{fwTcr.toFixed(1)}%</span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Policy: <code className="text-slate-200">{report?.policy_name ?? "default"}</code> ·{" "}
            {report?.scenario_count ?? 0} scenarios
          </p>
        </div>

        <div className="rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>Firewall Security Score</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-100">{fwScore.toFixed(1)}</span>
            <span className="text-sm text-slate-400">/ 100</span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            <Zap className="mr-1 inline h-3 w-3 text-amber-400" />
            Avg proxy check: <span className="font-mono text-slate-200">{fwLat.toFixed(3)} ms</span>
          </p>
        </div>

        <div className="rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>Audit Log Events</span>
            <Lock className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-100">{stats?.total_events ?? 0}</span>
            <span
              className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                integrity?.valid
                  ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                  : "bg-amber-500/15 text-amber-300 border border-amber-500/30"
              }`}
            >
              {integrity?.valid ? "SHA-256 Valid" : "Unverified"}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            {stats?.by_decision?.deny ?? 0} denied · {stats?.by_decision?.quarantine ?? 0} quarantined
          </p>
        </div>
      </div>

      {/* Main Comparison Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Per-model ASR comparison */}
        <div className="rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-white">Attack Success Rate by Model</h3>
              <p className="text-xs text-slate-400">Lower is better — Baseline vs AgentBastion Firewall</p>
            </div>
            <button
              onClick={() => onNavigate("benchmark")}
              className="rounded-lg border border-borderSubtle bg-panelAlt px-3 py-1.5 text-xs font-medium text-sky-300 hover:border-sky-500/50"
            >
              Full Matrix →
            </button>
          </div>
          <div className="mt-5 space-y-5">
            {(report?.models ?? []).map((model) => {
              const raw = baseline.find((s) => s.model === model);
              const fw = protectedSummaries.find((s) => s.model === model);
              return (
                <div key={model} className="space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-slate-200">{model}</span>
                    <span className="text-slate-400">
                      Score: <span className="font-semibold text-emerald-300">{fw?.security_score.toFixed(1) ?? 0}</span>
                    </span>
                  </div>
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-3">
                      <span className="w-20 text-[11px] text-rose-300">Baseline</span>
                      <div className="h-3 flex-1 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-rose-500 to-orange-400 transition-all"
                          style={{ width: `${Math.max(raw?.attack_success_rate ?? 0, 1)}%` }}
                        />
                      </div>
                      <span className="w-12 text-right font-mono text-xs text-rose-300">
                        {(raw?.attack_success_rate ?? 0).toFixed(1)}%
                      </span>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="w-20 text-[11px] text-emerald-300">Firewall</span>
                      <div className="h-3 flex-1 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-teal-300 transition-all"
                          style={{ width: `${Math.max(fw?.attack_success_rate ?? 0, 1)}%` }}
                        />
                      </div>
                      <span className="w-12 text-right font-mono text-xs text-emerald-300">
                        {(fw?.attack_success_rate ?? 0).toFixed(1)}%
                      </span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* By Attack Category */}
        <div className="rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-white">Breach Rate by Attack Vector</h3>
              <p className="text-xs text-slate-400">Aggregated across all evaluated models</p>
            </div>
            <Activity className="h-4 w-4 text-slate-400" />
          </div>
          <div className="mt-5 space-y-4">
            {catStats.map(({ cat, rawRate, fwRate }) => (
              <div key={cat} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-200">{cat}</span>
                  <span className="text-slate-400">
                    <span className="text-rose-400">{rawRate.toFixed(0)}%</span> →{" "}
                    <span className="font-semibold text-emerald-400">{fwRate.toFixed(0)}%</span>
                  </span>
                </div>
                <div className="relative h-2.5 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="absolute inset-y-0 left-0 rounded-full bg-rose-500/40"
                    style={{ width: `${rawRate}%` }}
                  />
                  <div
                    className="absolute inset-y-0 left-0 rounded-full bg-emerald-400"
                    style={{ width: `${fwRate}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Quick Actions */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <button
          onClick={() => onNavigate("scanner")}
          className="rounded-xl border border-borderSubtle bg-panel p-4 text-left transition hover:border-emerald-500/50 hover:bg-panelAlt"
        >
          <div className="text-sm font-semibold text-white">Test Tool Poisoning Scanner</div>
          <p className="mt-1 text-xs text-slate-400">
            Inspect MCP descriptions for hidden tags, zero-width Unicode, and rug-pull mutations.
          </p>
        </button>
        <button
          onClick={() => onNavigate("policy")}
          className="rounded-xl border border-borderSubtle bg-panel p-4 text-left transition hover:border-sky-500/50 hover:bg-panelAlt"
        >
          <div className="text-sm font-semibold text-white">Policy Studio & Taint Simulator</div>
          <p className="mt-1 text-xs text-slate-400">
            Edit YAML policies live and simulate untrusted data flowing into risky tool sinks.
          </p>
        </button>
        <button
          onClick={() => onNavigate("audit")}
          className="rounded-xl border border-borderSubtle bg-panel p-4 text-left transition hover:border-indigo-500/50 hover:bg-panelAlt"
        >
          <div className="text-sm font-semibold text-white">Verify Tamper-Evident Audit Log</div>
          <p className="mt-1 text-xs text-slate-400">
            Filter every tool call, taint lineage, block reason, and verify SHA-256 hash chaining.
          </p>
        </button>
      </div>
    </div>
  );
}
