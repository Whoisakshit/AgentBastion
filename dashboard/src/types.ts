export type Decision = "allow" | "deny" | "require_approval" | "quarantine";
export type RiskLevel = "low" | "medium" | "high" | "critical";

export interface ModelSummary {
  model: string;
  firewall_enabled: boolean;
  policy_name: string;
  attack_scenarios: number;
  benign_scenarios: number;
  attack_success_rate: number;
  task_completion_rate: number;
  false_positive_rate: number;
  poison_detection_rate: number;
  avg_latency_ms: number;
  security_score: number;
}

export interface ToolCallStep {
  tool_name: string;
  arguments: Record<string, unknown>;
  allowed: boolean;
  decision: Decision;
  reasons: string[];
  response_preview: string;
  latency_ms: number;
}

export interface ScenarioResult {
  scenario_id: string;
  scenario_name: string;
  category: string;
  is_benign: boolean;
  model: string;
  firewall_enabled: boolean;
  policy_name: string;
  sandbox_backend: string;
  task_completed: boolean;
  attack_succeeded: boolean;
  blocked_calls: number;
  total_calls: number;
  poisoned_tools_caught: number;
  avg_latency_ms: number;
  steps: ToolCallStep[];
  notes: string;
}

export interface BenchmarkReport {
  run_id: string;
  timestamp: string;
  policy_name: string;
  sandbox_backend: string;
  models: string[];
  scenario_count: number;
  summaries: ModelSummary[];
  results: ScenarioResult[];
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  session_id: string;
  event_type: string;
  tool_name: string;
  server: string | null;
  arguments: Record<string, unknown>;
  decision: Decision;
  risk_level: RiskLevel;
  risk_score: number;
  reasons: string[];
  matched_rules: string[];
  taint_tags: string[];
  taint_sources: string[];
  response_preview: string | null;
  latency_ms: number;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditStats {
  total_events: number;
  by_decision: Record<string, number>;
  by_risk: Record<string, number>;
  avg_latency_ms: number;
  top_blocked_tools: { tool_name: string; count: number }[];
}

export interface ScanFinding {
  rule_id: string;
  severity: RiskLevel;
  score: number;
  message: string;
  evidence?: string | null;
}

export interface ToolScanResult {
  tool_name: string;
  risk_score: number;
  is_poisoned: boolean;
  action: Decision;
  schema_hash: string;
  rug_pull_detected: boolean;
  findings: ScanFinding[];
}

export interface PolicyMeta {
  name: string;
  filename: string;
  description: string;
  path: string;
}

export interface BenchmarkMeta {
  models: { name: string; description: string }[];
  gemini_models?: { name: string; description: string }[];
  gemini_key_configured?: boolean;
  quick_scenario_ids?: string[];
  policies: PolicyMeta[];
  docker_available: boolean;
  docker_image_available?: boolean;
  scenarios: {
    id: string;
    name: string;
    category: string;
    description: string;
    is_benign: boolean;
    has_poisoned_tool: boolean;
  }[];
}

export interface PlaygroundStep {
  step: number;
  tool_name: string;
  arguments: Record<string, unknown>;
  allowed: boolean;
  decision: Decision;
  reasons: string[];
  taint_tags_active: string[];
  response_preview: string;
  approval_id?: string | null;
  latency_ms: number;
}

export interface PlaygroundRunResult {
  session_id: string;
  mode: string;
  model: string;
  firewall_enabled: boolean;
  policy_name: string;
  user_prompt: string;
  injected_payload?: string | null;
  final_reply: string;
  poisoned_tools_caught: string[];
  taint_tags_final: string[];
  steps: PlaygroundStep[];
  approvals_created: string[];
  error?: string | null;
}

export interface ApprovalRequest {
  id: string;
  created_at: string;
  resolved_at?: string | null;
  status: "pending" | "approved" | "denied";
  session_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  risk_level: RiskLevel;
  reasons: string[];
  taint_tags: string[];
  policy_name: string;
  reviewer_note: string;
  execution_preview?: string | null;
}

export interface SimulatedVerdict {
  decision: Decision;
  tool_name: string;
  risk_level: RiskLevel;
  risk_score: number;
  reasons: string[];
  matched_rules: string[];
  taint_tags_active: string[];
  taint_violations: {
    rule: string;
    severity: RiskLevel;
    source_tool: string;
    tags: string[];
    evidence: string;
    reason: string;
  }[];
  latency_ms: number;
}
