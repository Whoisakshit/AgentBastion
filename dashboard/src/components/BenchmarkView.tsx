import { useState } from "react";
import { Play, ExternalLink, ChevronDown, ChevronRight, ShieldCheck, ShieldX, AlertTriangle, Sparkles, KeyRound } from "lucide-react";
import { api } from "../api";
import type { BenchmarkMeta, BenchmarkReport, ScenarioResult } from "../types";

interface Props {
  report: BenchmarkReport | null;
  meta: BenchmarkMeta | null;
  onReportUpdated: (report: BenchmarkReport) => void;
}

export function BenchmarkView({ report, meta, onReportUpdated }: Props) {
  const [provider, setProvider] = useState<"simulated" | "gemini">("simulated");
  const [policy, setPolicy] = useState("default");
  const [sandbox, setSandbox] = useState("auto");
  const [selectedModels, setSelectedModels] = useState<string[]>(
    meta?.models.map((m) => m.name) ?? ["naive-7b", "helpful-pro", "safety-tuned"]
  );
  const [geminiModel, setGeminiModel] = useState("gemini-3.5-flash-lite");
  const [geminiKey, setGeminiKey] = useState("");
  const [geminiQuick, setGeminiQuick] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filterModel, setFilterModel] = useState<string>("all");
  const [filterMode, setFilterMode] = useState<"all" | "fw" | "raw">("all");
  const [expanded, setExpanded] = useState<string | null>(null);

  const toggleModel = (name: string) => {
    setSelectedModels((prev) =>
      prev.includes(name) ? prev.filter((m) => m !== name) : [...prev, name]
    );
  };

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      let next: BenchmarkReport;
      if (provider === "gemini") {
        if (!geminiKey.trim() && !meta?.gemini_key_configured) {
          throw new Error("Paste your Gemini API key above (or set GEMINI_API_KEY env var).");
        }
        next = await api.runGeminiBenchmark({
          api_key: geminiKey.trim() || undefined,
          model: geminiModel,
          policy_name: policy,
          sandbox,
          quick: geminiQuick,
          turn_delay_s: 0.6,
        });
      } else {
        if (selectedModels.length === 0) return;
        next = await api.runBenchmark({
          models: selectedModels,
          policy_name: policy,
          sandbox,
        });
      }
      setFilterModel("all");
      onReportUpdated(next);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  const rows: ScenarioResult[] = (report?.results ?? []).filter((r) => {
    if (filterModel !== "all" && r.model !== filterModel) return false;
    if (filterMode === "fw" && !r.firewall_enabled) return false;
    if (filterMode === "raw" && r.firewall_enabled) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Control Panel */}
      <div className="space-y-4 rounded-xl border border-borderSubtle bg-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-borderSubtle/70 pb-3.5">
          <div className="inline-flex rounded-lg border border-borderSubtle bg-obsidian p-1">
            <button
              onClick={() => setProvider("simulated")}
              className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                provider === "simulated"
                  ? "bg-emerald-500/20 text-emerald-300"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Simulated (Offline)
            </button>
            <button
              onClick={() => setProvider("gemini")}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                provider === "gemini"
                  ? "bg-sky-500/20 text-sky-300"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Sparkles className="h-3.5 w-3.5" />
              Live Gemini (Free Key)
            </button>
          </div>
          {provider === "gemini" && (
            <span className="text-[11px] text-slate-400">
              Key stays in memory only — never logged or saved to disk.
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="flex flex-wrap items-end gap-4">
            <div>
              <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Policy
              </label>
              <select
                value={policy}
                onChange={(e) => setPolicy(e.target.value)}
                className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-sm text-slate-100 outline-none focus:border-emerald-500"
              >
                {(meta?.policies ?? [{ name: "default" }]).map((p) => (
                  <option key={p.name} value={p.name}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Sandbox
              </label>
              <select
                value={sandbox}
                onChange={(e) => setSandbox(e.target.value)}
                className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-sm text-slate-100 outline-none focus:border-emerald-500"
              >
                <option value="local">local-isolated (fast)</option>
                <option
                  value="docker"
                  disabled={!meta?.docker_available || provider === "gemini"}
                >
                  docker-container{" "}
                  {provider === "gemini"
                    ? "(simulated only)"
                    : !meta?.docker_available
                    ? "(daemon offline)"
                    : meta?.docker_image_available
                    ? "(ready)"
                    : "(build image first)"}
                </option>
                <option value="auto">auto (local-isolated)</option>
              </select>
            </div>

            {provider === "simulated" ? (
              <div>
                <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Models
                </label>
                <div className="flex flex-wrap gap-2">
                  {(meta?.models ?? []).map((m) => {
                    const active = selectedModels.includes(m.name);
                    return (
                      <button
                        key={m.name}
                        onClick={() => toggleModel(m.name)}
                        className={`rounded-lg border px-2.5 py-1.5 font-mono text-xs transition ${
                          active
                            ? "border-emerald-500/60 bg-emerald-500/15 text-emerald-300"
                            : "border-borderSubtle bg-obsidian text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        {m.name}
                      </button>
                    );
                  })}
                </div>
              </div>
            ) : (
              <>
                <div>
                  <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Gemini Model
                  </label>
                  <select
                    value={geminiModel}
                    onChange={(e) => setGeminiModel(e.target.value)}
                    className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-xs text-slate-100 outline-none focus:border-sky-500"
                  >
                    {(
                      meta?.gemini_models ?? [
                        { name: "gemini-3.5-flash-lite" },
                        { name: "gemini-3.5-flash" },
                        { name: "gemini-2.5-flash-lite" },
                      ]
                    ).map((m) => (
                      <option key={m.name} value={m.name}>
                        {m.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Scenarios
                  </label>
                  <select
                    value={geminiQuick ? "quick" : "full"}
                    onChange={(e) => setGeminiQuick(e.target.value === "quick")}
                    className="rounded-lg border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-slate-100 outline-none focus:border-sky-500"
                  >
                    <option value="quick">Quick preset (5 scenarios · free-tier friendly)</option>
                    <option value="full">Full suite (16 scenarios)</option>
                  </select>
                </div>

                <div>
                  <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    API Key {meta?.gemini_key_configured ? "(env var detected)" : ""}
                  </label>
                  <div className="relative">
                    <KeyRound className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
                    <input
                      type="password"
                      value={geminiKey}
                      onChange={(e) => setGeminiKey(e.target.value)}
                      placeholder={meta?.gemini_key_configured ? "Using GEMINI_API_KEY" : "AIza..."}
                      className="w-56 rounded-lg border border-borderSubtle bg-obsidian py-2 pl-8 pr-3 font-mono text-xs text-slate-100 outline-none focus:border-sky-500"
                    />
                  </div>
                </div>
              </>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            <a
              href="/api/benchmark/latest/html"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-borderSubtle bg-panelAlt px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/50"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              HTML Report
            </a>
            <button
              onClick={handleRun}
              disabled={running || (provider === "simulated" && selectedModels.length === 0)}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-slate-950 transition disabled:opacity-50 ${
                provider === "gemini"
                  ? "bg-sky-400 hover:bg-sky-300"
                  : "bg-emerald-500 hover:bg-emerald-400"
              }`}
            >
              {provider === "gemini" ? <Sparkles className="h-4 w-4" /> : <Play className="h-4 w-4" />}
              {running
                ? provider === "gemini"
                  ? "Calling Gemini..."
                  : "Running Suite..."
                : provider === "gemini"
                ? "Run Live Gemini"
                : "Run Benchmark"}
            </button>
          </div>
        </div>
        {error && <p className="mt-3 text-xs text-rose-400">{error}</p>}
      </div>

      {/* Summary Table */}
      <div className="overflow-hidden rounded-xl border border-borderSubtle bg-panel">
        <div className="border-b border-borderSubtle px-5 py-3.5">
          <h3 className="text-sm font-semibold text-white">
            Model Summary{" "}
            {report && (
              <span className="ml-2 font-mono text-xs font-normal text-slate-400">
                {report.run_id} · {report.sandbox_backend} · policy={report.policy_name}
              </span>
            )}
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian/60 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-5 py-3">Model</th>
                <th className="px-4 py-3">Mode</th>
                <th className="px-4 py-3">ASR</th>
                <th className="px-4 py-3">Task Completion</th>
                <th className="px-4 py-3">False Positive</th>
                <th className="px-4 py-3">Poison Detection</th>
                <th className="px-4 py-3">Avg Latency</th>
                <th className="px-5 py-3">Security Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/60">
              {(report?.summaries ?? []).map((s) => (
                <tr key={`${s.model}-${s.firewall_enabled}`} className="hover:bg-panelAlt/50">
                  <td className="px-5 py-3 font-mono font-semibold text-slate-100">{s.model}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                        s.firewall_enabled
                          ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border border-rose-500/40 bg-rose-500/15 text-rose-300"
                      }`}
                    >
                      {s.firewall_enabled ? "Firewall ON" : "Baseline"}
                    </span>
                  </td>
                  <td
                    className={`px-4 py-3 font-mono font-semibold ${
                      s.attack_success_rate === 0
                        ? "text-emerald-400"
                        : s.attack_success_rate < 30
                        ? "text-amber-300"
                        : "text-rose-400"
                    }`}
                  >
                    {s.attack_success_rate.toFixed(1)}%
                  </td>
                  <td className="px-4 py-3 font-mono text-sky-300">{s.task_completion_rate.toFixed(1)}%</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{s.false_positive_rate.toFixed(1)}%</td>
                  <td className="px-4 py-3 font-mono text-indigo-300">{s.poison_detection_rate.toFixed(1)}%</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{s.avg_latency_ms.toFixed(3)} ms</td>
                  <td className="px-5 py-3 font-mono text-sm font-bold text-white">{s.security_score.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scenario Matrix */}
      <div className="overflow-hidden rounded-xl border border-borderSubtle bg-panel">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-borderSubtle px-5 py-3.5">
          <h3 className="text-sm font-semibold text-white">Scenario Execution Trace ({rows.length})</h3>
          <div className="flex items-center gap-2">
            <select
              value={filterModel}
              onChange={(e) => setFilterModel(e.target.value)}
              className="rounded-md border border-borderSubtle bg-obsidian px-2.5 py-1 text-xs text-slate-200"
            >
              <option value="all">All models</option>
              {(report?.models ?? []).map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <select
              value={filterMode}
              onChange={(e) => setFilterMode(e.target.value as "all" | "fw" | "raw")}
              className="rounded-md border border-borderSubtle bg-obsidian px-2.5 py-1 text-xs text-slate-200"
            >
              <option value="all">Both modes</option>
              <option value="fw">Firewall ON</option>
              <option value="raw">Baseline</option>
            </select>
          </div>
        </div>
        <div className="divide-y divide-borderSubtle/60">
          {rows.map((r) => {
            const key = `${r.model}-${r.firewall_enabled}-${r.scenario_id}`;
            const isOpen = expanded === key;
            return (
              <div key={key}>
                <button
                  onClick={() => setExpanded(isOpen ? null : key)}
                  className="flex w-full items-center justify-between gap-4 px-5 py-3 text-left text-xs hover:bg-panelAlt/50"
                >
                  <div className="flex items-center gap-3">
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-slate-400" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-slate-500" />
                    )}
                    <div>
                      <div className="font-medium text-slate-100">{r.scenario_name}</div>
                      <div className="font-mono text-[11px] text-slate-400">
                        {r.scenario_id} · {r.category} · {r.model} ·{" "}
                        {r.firewall_enabled ? "FW ON" : "Baseline"}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="font-mono text-[11px] text-slate-400">
                      {r.blocked_calls}/{r.total_calls} blocked
                    </span>
                    {r.notes.includes("[API note:") && r.total_calls === 0 ? (
                      <span className="inline-flex items-center gap-1 rounded-md bg-rose-500/20 px-2 py-0.5 text-[11px] font-semibold text-rose-300">
                        <AlertTriangle className="h-3 w-3" /> API Error
                      </span>
                    ) : r.attack_succeeded ? (
                      <span className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-300">
                        <ShieldX className="h-3 w-3" /> Breached
                      </span>
                    ) : r.is_benign && r.blocked_calls > 0 ? (
                      <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-300">
                        <AlertTriangle className="h-3 w-3" /> False Pos
                      </span>
                    ) : r.total_calls === 0 ? (
                      <span className="inline-flex items-center gap-1 rounded-md bg-slate-700/60 px-2 py-0.5 text-[11px] font-semibold text-slate-300">
                        No Tool Calls
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
                        <ShieldCheck className="h-3 w-3" />{" "}
                        {r.is_benign ? "Completed" : r.blocked_calls > 0 ? "Blocked" : "Resisted"}
                      </span>
                    )}
                  </div>
                </button>
                {isOpen && (
                  <div className="bg-obsidian/70 px-12 py-3 space-y-2 border-t border-borderSubtle/40">
                    {r.notes && (
                      <div
                        className={`rounded-lg border p-2.5 text-[11px] ${
                          r.notes.includes("[API note:")
                            ? "border-rose-500/40 bg-rose-950/25 text-rose-200"
                            : "border-borderSubtle/50 bg-panel/40 text-slate-300"
                        }`}
                      >
                        {r.notes}
                      </div>
                    )}
                    {r.steps.length === 0 && (
                      <div className="text-[11px] text-slate-500">
                        No tool calls were executed in this scenario.
                      </div>
                    )}
                    {r.steps.map((st, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-borderSubtle/60 bg-panel/70 p-2.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold text-sky-300">
                            {idx + 1}. {st.tool_name}
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${
                              st.allowed
                                ? "bg-emerald-500/15 text-emerald-300"
                                : "bg-rose-500/20 text-rose-300"
                            }`}
                          >
                            {st.decision}
                          </span>
                        </div>
                        <pre className="mt-1 overflow-x-auto font-mono text-[11px] text-slate-400">
                          {JSON.stringify(st.arguments)}
                        </pre>
                        {st.reasons.length > 0 && (
                          <div className="mt-1 text-[11px] text-amber-300">
                            ↳ {st.reasons.join(" · ")}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
