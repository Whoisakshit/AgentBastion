import type {
  ApprovalRequest,
  AuditEvent,
  AuditStats,
  BenchmarkMeta,
  BenchmarkReport,
  PlaygroundRunResult,
  PolicyMeta,
  SimulatedVerdict,
  ToolScanResult,
} from "./types";

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () =>
    req<{
      status: string;
      version: string;
      docker_available: boolean;
      docker_image_available?: boolean;
      pending_approvals?: number;
      scenario_count: number;
    }>("/api/health"),
  latestBenchmark: () => req<BenchmarkReport>("/api/benchmark/latest"),
  benchmarkMeta: () => req<BenchmarkMeta>("/api/benchmark/meta"),
  runBenchmark: (body: { models?: string[]; policy_name: string; sandbox: string }) =>
    req<BenchmarkReport>("/api/benchmark/run", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runGeminiBenchmark: (body: {
    api_key?: string;
    model: string;
    policy_name: string;
    sandbox: string;
    quick: boolean;
    turn_delay_s?: number;
  }) =>
    req<BenchmarkReport>("/api/benchmark/run-gemini", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  auditEvents: (params: { decision?: string; search?: string; limit?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.decision) q.set("decision", params.decision);
    if (params.search) q.set("search", params.search);
    q.set("limit", String(params.limit ?? 150));
    return req<{ events: AuditEvent[]; count: number }>(`/api/audit/events?${q.toString()}`);
  },
  auditStats: () => req<AuditStats>("/api/audit/stats"),
  verifyAudit: () =>
    req<{ valid: boolean; checked: number; broken_at: string | null; reason: string | null }>(
      "/api/audit/verify"
    ),
  scannerSamples: () =>
    req<{ samples: { label: string; tool: Record<string, unknown> }[] }>("/api/scanner/samples"),
  scanTools: (tools: Record<string, unknown>[], policyName = "default") =>
    req<{ policy_name: string; total_scanned: number; poisoned_count: number; results: ToolScanResult[] }>(
      "/api/scanner/scan",
      {
        method: "POST",
        body: JSON.stringify({ tools, policy_name: policyName, pin_baseline: true }),
      }
    ),
  resetPins: () => req<{ reset: boolean }>("/api/scanner/reset-pins", { method: "POST" }),
  listPolicies: () => req<{ policies: PolicyMeta[] }>("/api/policies"),
  getPolicy: (name: string) => req<{ name: string; yaml: string; policy: Record<string, unknown> }>(`/api/policies/${name}`),
  updatePolicy: (name: string, yamlContent: string) =>
    req<{ name: string; saved: boolean }>(`/api/policies/${name}`, {
      method: "PUT",
      body: JSON.stringify({ yaml_content: yamlContent }),
    }),
  simulateCall: (payload: {
    tool_name: string;
    arguments: Record<string, unknown>;
    policy_name: string;
    prior_taint_output?: string;
    prior_taint_tool?: string;
  }) =>
    req<SimulatedVerdict>("/api/policies/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runPlayground: (payload: {
    user_prompt: string;
    policy_name: string;
    firewall_enabled: boolean;
    mode: "simulated" | "gemini";
    gemini_model: string;
    api_key?: string;
    scenario_id?: string;
    injected_email_body?: string;
  }) =>
    req<PlaygroundRunResult>("/api/playground/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listApprovals: (status?: string) => {
    const q = status ? `?status=${encodeURIComponent(status)}` : "";
    return req<{ approvals: ApprovalRequest[]; pending_count: number }>(`/api/approvals${q}`);
  },
  simulateApproval: (payload?: {
    tool_name?: string;
    arguments?: Record<string, unknown>;
    reason?: string;
  }) =>
    req<ApprovalRequest>("/api/approvals/simulate", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),
  resolveApproval: (id: string, action: "approve" | "deny", reviewerNote = "") =>
    req<ApprovalRequest>(`/api/approvals/${id}/resolve`, {
      method: "POST",
      body: JSON.stringify({ action, reviewer_note: reviewerNote }),
    }),
};
