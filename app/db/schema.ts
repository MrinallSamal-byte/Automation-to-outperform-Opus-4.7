import {
  mysqlTable,
  mysqlEnum,
  serial,
  bigint,
  varchar,
  text,
  timestamp,
  float,
  json,
  int,
  boolean,
  index,
} from "drizzle-orm/mysql-core";

// ─────────────────────────────────────────────────────────────────────────────
// USERS (auth — provided by backend-building init)
// ─────────────────────────────────────────────────────────────────────────────
export const users = mysqlTable("users", {
  id: serial("id").primaryKey(),
  unionId: varchar("unionId", { length: 255 }).notNull().unique(),
  name: varchar("name", { length: 255 }),
  email: varchar("email", { length: 320 }),
  avatar: text("avatar"),
  role: mysqlEnum("role", ["user", "admin"]).default("user").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().notNull().$onUpdate(() => new Date()),
  lastSignInAt: timestamp("lastSignInAt").defaultNow().notNull(),
});

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;

// ─────────────────────────────────────────────────────────────────────────────
// PIPELINE RUNS (SentinelState master record)
// ─────────────────────────────────────────────────────────────────────────────
export const pipelineRuns = mysqlTable("pipeline_runs", {
  id: serial("id").primaryKey(),
  runId: varchar("run_id", { length: 64 }).notNull().unique(),
  repositoryUrl: text("repository_url").notNull(),
  repositoryFingerprint: varchar("repository_fingerprint", { length: 128 }).notNull(),
  currentPhase: mysqlEnum("current_phase", [
    "reconnaissance",
    "threat_analysis",
    "remediation",
    "icl_cycle_1",
    "icl_cycle_2",
    "icl_cycle_3",
    "sandbox",
    "commit",
    "halted",
    "human_escalation",
  ]).default("reconnaissance").notNull(),
  haltReason: text("halt_reason"),
  merkleRoot: varchar("merkle_root", { length: 128 }),
  allIclCyclesClear: boolean("all_icl_cycles_clear").default(false),
  allGatesPassed: boolean("all_gates_passed").default(false),
  humanEscalationRequired: boolean("human_escalation_required").default(false),
  finalPatchChecksum: varchar("final_patch_checksum", { length: 128 }),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull().$onUpdate(() => new Date()),
}, (table) => [
  index("idx_runs_phase").on(table.currentPhase),
  index("idx_runs_created").on(table.createdAt),
]);

export type PipelineRun = typeof pipelineRuns.$inferSelect;

// ─────────────────────────────────────────────────────────────────────────────
// RECONNAISSANCE REPORTS
// ─────────────────────────────────────────────────────────────────────────────
export const reconnaissanceReports = mysqlTable("reconnaissance_reports", {
  id: serial("id").primaryKey(),
  reportId: varchar("report_id", { length: 64 }).notNull().unique(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  previousChecksum: varchar("previous_checksum", { length: 128 }),
  repositoryFingerprint: varchar("repository_fingerprint", { length: 128 }).notNull(),
  totalFilesRequired: int("total_files_required").notNull(),
  totalFilesIngested: int("total_files_ingested").notNull(),
  missingFiles: json("missing_files").$type<string[]>(),
  crossReferenceCoverage: float("cross_reference_coverage").notNull(),
  contextCompletenessScore: float("context_completeness_score").notNull(),
  codeContext: json("code_context").$type<Record<string, unknown>>(),
  reasoningTraceUri: text("reasoning_trace_uri"),
  modelAttribution: json("model_attribution").$type<Record<string, string>>(),
  checksum: varchar("checksum", { length: 128 }).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_recon_run").on(table.runId),
]);

// ─────────────────────────────────────────────────────────────────────────────
// VULNERABILITY CANDIDATES
// ─────────────────────────────────────────────────────────────────────────────
export const vulnerabilityCandidates = mysqlTable("vulnerability_candidates", {
  id: serial("id").primaryKey(),
  candidateId: varchar("candidate_id", { length: 64 }).notNull().unique(),
  reportId: varchar("report_id", { length: 64 }).notNull(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  cweId: varchar("cwe_id", { length: 32 }),
  cveReferences: json("cve_references").$type<string[]>(),
  severity: mysqlEnum("severity", ["critical", "high", "medium", "low", "info"]).notNull(),
  confidence: float("confidence").notNull(),
  filePath: text("file_path").notNull(),
  lineStart: int("line_start").notNull(),
  lineEnd: int("line_end").notNull(),
  columnStart: int("column_start"),
  columnEnd: int("column_end"),
  functionName: varchar("function_name", { length: 256 }),
  className: varchar("class_name", { length: 256 }),
  evidenceChain: json("evidence_chain").$type<Array<Record<string, unknown>>>(),
  description: text("description").notNull(),
  modelAttribution: varchar("model_attribution", { length: 128 }).notNull(),
  contextCompletenessScore: float("context_completeness_score").notNull(),
  crossReferenceCoverage: float("cross_reference_coverage").notNull(),
  fullContextIncluded: boolean("full_context_included").default(true),
  disputes: json("disputes").$type<Array<Record<string, unknown>>>(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_cand_report").on(table.reportId),
  index("idx_cand_run").on(table.runId),
  index("idx_cand_severity").on(table.severity),
]);

// ─────────────────────────────────────────────────────────────────────────────
// THREAT ANALYSIS REPORTS
// ─────────────────────────────────────────────────────────────────────────────
export const threatAnalysisReports = mysqlTable("threat_analysis_reports", {
  id: serial("id").primaryKey(),
  reportId: varchar("report_id", { length: 64 }).notNull().unique(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  previousChecksum: varchar("previous_checksum", { length: 128 }).notNull(),
  repositoryFingerprint: varchar("repository_fingerprint", { length: 128 }).notNull(),
  validatedThreats: json("validated_threats").$type<string[]>(), // candidate IDs
  fixStrategies: json("fix_strategies").$type<Array<Record<string, unknown>>>(),
  attackTrees: json("attack_trees").$type<Array<Record<string, unknown>>>(),
  impactScores: json("impact_scores").$type<Array<Record<string, unknown>>>(),
  reasoningTraceUri: text("reasoning_trace_uri"),
  modelAttribution: json("model_attribution").$type<Record<string, string>>(),
  checksum: varchar("checksum", { length: 128 }).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_threat_run").on(table.runId),
]);

// ─────────────────────────────────────────────────────────────────────────────
// PROPOSED PATCHES
// ─────────────────────────────────────────────────────────────────────────────
export const proposedPatches = mysqlTable("proposed_patches", {
  id: serial("id").primaryKey(),
  patchId: varchar("patch_id", { length: 64 }).notNull().unique(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  previousChecksum: varchar("previous_checksum", { length: 128 }).notNull(),
  targetStrategyId: varchar("target_strategy_id", { length: 64 }).notNull(),
  hunks: json("hunks").$type<Array<Record<string, unknown>>>(),
  patchSafetyReport: json("patch_safety_report").$type<Record<string, unknown>>(),
  gate1Status: mysqlEnum("gate1_status", ["passed", "failed", "pending"]).default("pending").notNull(),
  gate1Verifier: varchar("gate1_verifier", { length: 128 }).default("deepseek-4r-pro"),
  patchChecksum: varchar("patch_checksum", { length: 128 }).notNull(),
  reasoningTraceUri: text("reasoning_trace_uri"),
  checksum: varchar("checksum", { length: 128 }).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_patch_run").on(table.runId),
]);

// ─────────────────────────────────────────────────────────────────────────────
// ICL CYCLES (Iterative Consensus Loops)
// ─────────────────────────────────────────────────────────────────────────────
export const iclCycles = mysqlTable("icl_cycles", {
  id: serial("id").primaryKey(),
  cycleId: varchar("cycle_id", { length: 128 }).notNull(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  cycleNumber: int("cycle_number").notNull(), // 1, 2, or 3
  auditors: json("auditors").$type<string[]>(),
  mode: mysqlEnum("mode", ["independent", "debate"]).default("independent"),
  opusInitialConclusion: mysqlEnum("opus_initial_conclusion", [
    "clear",
    "new_issue_found",
    "partial_fix",
    "reject",
    "uncertain",
  ]),
  gptInitialConclusion: mysqlEnum("gpt_initial_conclusion", [
    "clear",
    "new_issue_found",
    "partial_fix",
    "reject",
    "uncertain",
  ]),
  debateRounds: json("debate_rounds").$type<Array<Record<string, unknown>>>(),
  unifiedConclusion: mysqlEnum("unified_conclusion", [
    "clear",
    "needs_correction",
    "reject",
    "human_escalation",
  ]),
  unifiedConfidence: float("unified_confidence"),
  debateTranscriptUri: text("debate_transcript_uri"),
  checksumOfAuditedDiff: varchar("checksum_of_audited_diff", { length: 128 }).notNull(),
  completedAt: timestamp("completed_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_icl_run").on(table.runId),
  index("idx_icl_cycle_num").on(table.cycleNumber),
]);

// ─────────────────────────────────────────────────────────────────────────────
// VERIFICATION GATES
// ─────────────────────────────────────────────────────────────────────────────
export const verificationGates = mysqlTable("verification_gates", {
  id: serial("id").primaryKey(),
  gateId: mysqlEnum("gate_id", [
    "gate_1_semantic",
    "gate_2_behavioral",
    "gate_3_runtime",
  ]).notNull(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  status: mysqlEnum("status", ["passed", "failed", "pending"]).default("pending").notNull(),
  verifier: varchar("verifier", { length: 128 }).notNull(),
  reportUri: text("report_uri"),
  checksum: varchar("checksum", { length: 128 }).notNull(),
  completedAt: timestamp("completed_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_gate_run").on(table.runId),
  index("idx_gate_type").on(table.gateId),
]);

// ─────────────────────────────────────────────────────────────────────────────
// AUDIT LOG (immutable append-only Merkle chain)
// ─────────────────────────────────────────────────────────────────────────────
export const auditLog = mysqlTable("audit_log", {
  id: serial("id").primaryKey(),
  entryId: varchar("entry_id", { length: 64 }).notNull().unique(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  previousHash: varchar("previous_hash", { length: 128 }),
  currentHash: varchar("current_hash", { length: 128 }).notNull(),
  eventType: varchar("event_type", { length: 128 }).notNull(),
  phase: varchar("phase", { length: 128 }).notNull(),
  modelAttribution: varchar("model_attribution", { length: 128 }),
  payload: json("payload").$type<Record<string, unknown>>(),
  timestamp: timestamp("timestamp").defaultNow().notNull(),
  checksum: varchar("checksum", { length: 128 }).notNull(),
}, (table) => [
  index("idx_audit_run").on(table.runId),
  index("idx_audit_timestamp").on(table.timestamp),
]);

// ─────────────────────────────────────────────────────────────────────────────
// SANDBOX EXECUTIONS
// ─────────────────────────────────────────────────────────────────────────────
export const sandboxExecutions = mysqlTable("sandbox_executions", {
  id: serial("id").primaryKey(),
  executionId: varchar("execution_id", { length: 64 }).notNull().unique(),
  runId: varchar("run_id", { length: 64 }).notNull(),
  vmType: mysqlEnum("vm_type", ["firecracker", "gvisor"]).default("firecracker"),
  patchApplied: boolean("patch_applied").default(false),
  buildSuccess: boolean("build_success").default(false),
  buildWarnings: int("build_warnings").default(0),
  testSuitePassed: boolean("test_suite_passed").default(false),
  testsPassed: int("tests_passed").default(0),
  testsTotal: int("tests_total").default(0),
  securityTestsPassed: boolean("security_tests_passed").default(false),
  fuzzingTestsPassed: boolean("fuzzing_tests_passed").default(false),
  fuzzingInputsTested: int("fuzzing_inputs_tested").default(0),
  behavioralDeviationDetected: boolean("behavioral_deviation_detected").default(false),
  executionLog: text("execution_log"),
  executionReport: json("execution_report").$type<Record<string, unknown>>(),
  startedAt: timestamp("started_at").defaultNow().notNull(),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_sandbox_run").on(table.runId),
]);

// ─────────────────────────────────────────────────────────────────────────────
// MODEL CONFIGURATIONS (Tier routing)
// ─────────────────────────────────────────────────────────────────────────────
export const modelConfigs = mysqlTable("model_configs", {
  id: serial("id").primaryKey(),
  configKey: varchar("config_key", { length: 128 }).notNull().unique(),
  modelName: varchar("model_name", { length: 256 }).notNull(),
  tier: mysqlEnum("tier", [
    "semantic_analyst",
    "pattern_hunter",
    "strategic_reasoner",
    "validator",
  ]).notNull(),
  priority: int("priority").notNull(),
  timeout: int("timeout").default(120),
  maxRetries: int("max_retries").default(3),
  contextWindow: bigint("context_window", { mode: "number" }),
  temperature: float("temperature").default(0.0),
  isActive: boolean("is_active").default(true),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull().$onUpdate(() => new Date()),
});
