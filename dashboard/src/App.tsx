import { useEffect, useState } from "react";
import { Shield, BarChart3, ScrollText, ScanSearch, FileCode2, LayoutDashboard, TerminalSquare, UserCheck } from "lucide-react";
import { api } from "./api";
import type { AuditStats, BenchmarkMeta, BenchmarkReport } from "./types";
import { OverviewView } from "./components/OverviewView";
import { BenchmarkView } from "./components/BenchmarkView";
import { AuditLogView } from "./components/AuditLogView";
import { ScannerView } from "./components/ScannerView";
import { PolicyView } from "./components/PolicyView";
import { PlaygroundView } from "./components/PlaygroundView";
import { ApprovalsView } from "./components/ApprovalsView";

type Tab = "overview" | "benchmark" | "playground" | "approvals" | "audit" | "scanner" | "policy";

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [meta, setMeta] = useState<BenchmarkMeta | null>(null);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [integrity, setIntegrity] = useState<{ valid: boolean; checked: number } | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState(0);

  const refreshAll = async () => {
    const [rep, m, st, ver, health] = await Promise.all([
      api.latestBenchmark(),
      api.benchmarkMeta(),
      api.auditStats(),
      api.verifyAudit(),
      api.health(),
    ]);
    setReport(rep);
    setMeta(m);
    setStats(st);
    setIntegrity(ver);
    setPendingApprovals(health.pending_approvals ?? 0);
  };

  useEffect(() => {
    refreshAll().catch(() => {});
  }, []);

  const navItems: { id: Tab; label: string; icon: typeof LayoutDashboard; badge?: number }[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboard },
    { id: "benchmark", label: "Benchmark", icon: BarChart3 },
    { id: "playground", label: "Playground", icon: TerminalSquare },
    { id: "approvals", label: "Approvals", icon: UserCheck, badge: pendingApprovals },
    { id: "audit", label: "Audit Log", icon: ScrollText },
    { id: "scanner", label: "Tool Scanner", icon: ScanSearch },
    { id: "policy", label: "Policy Studio", icon: FileCode2 },
  ];

  const activeSandboxLabel = report?.sandbox_backend ?? "local-isolated";

  return (
    <div className="min-h-screen">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-borderSubtle bg-obsidian/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-emerald-400 to-cyan-500 shadow-lg shadow-emerald-500/20">
              <Shield className="h-5 w-5 text-slate-950" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">AgentBastion</h1>
              <p className="text-[11px] text-slate-400">
                MCP Firewall Proxy · Taint Defense · Red-Team Benchmark
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1 rounded-xl border border-borderSubtle bg-panel p-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setTab(item.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "bg-emerald-500/15 text-emerald-300 shadow-sm"
                      : "text-slate-400 hover:bg-panelAlt hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {item.label}
                  {item.badge !== undefined && item.badge > 0 && (
                    <span className="ml-0.5 rounded-full bg-amber-500 px-1.5 py-0.2 font-mono text-[10px] font-bold text-slate-950">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="hidden items-center gap-2 text-[11px] sm:flex">
            <span
              className={`rounded-full border px-2.5 py-1 font-mono ${
                activeSandboxLabel === "docker-container"
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-700 bg-panel text-slate-400"
              }`}
            >
              last run: {activeSandboxLabel}
            </span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-5 py-6">
        {tab === "overview" && (
          <OverviewView
            report={report}
            stats={stats}
            integrity={integrity}
            onNavigate={(next) => setTab(next)}
          />
        )}
        {tab === "benchmark" && (
          <BenchmarkView
            report={report}
            meta={meta}
            onReportUpdated={(next) => {
              setReport(next);
              api.auditStats().then(setStats).catch(() => {});
              api.verifyAudit().then(setIntegrity).catch(() => {});
            }}
          />
        )}
        {tab === "playground" && (
          <PlaygroundView
            meta={meta}
            onApprovalsChanged={() => {
              api.listApprovals("pending").then((r) => setPendingApprovals(r.pending_count)).catch(() => {});
              api.auditStats().then(setStats).catch(() => {});
              api.verifyAudit().then(setIntegrity).catch(() => {});
            }}
            onOpenApprovals={() => setTab("approvals")}
          />
        )}
        {tab === "approvals" && (
          <ApprovalsView
            onPendingChanged={(count) => {
              setPendingApprovals(count);
              api.auditStats().then(setStats).catch(() => {});
              api.verifyAudit().then(setIntegrity).catch(() => {});
            }}
          />
        )}
        {tab === "audit" && <AuditLogView />}
        {tab === "scanner" && <ScannerView />}
        {tab === "policy" && <PolicyView />}
      </main>
    </div>
  );
}
