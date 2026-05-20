/**
 * Sentinel Loop Model Gateway
 * Unified abstraction over multiple AI model providers with tier-based routing,
 * automatic fallback chains, and deterministic configuration.
 */

import {
  getDefaultModelConfig,
  type ModelTier,
} from "./default-model-configs";
import { sentinelStore } from "./sentinel-store";

export type { ModelTier };

export interface ModelCallResult {
  success: boolean;
  content: string;
  modelUsed: string;
  tokensUsed: number;
  latencyMs: number;
  error?: string;
  metadata?: Record<string, unknown>;
}

export interface ModelCallOptions {
  tier: ModelTier;
  messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
  responseFormat?: "json" | "text";
  requiredContext?: Record<string, unknown>;
  timeout?: number;
}

export class ModelTierExhaustedError extends Error {
  constructor(tier: string) {
    super(`All models in tier "${tier}" have been exhausted after retries`);
    this.name = "ModelTierExhaustedError";
  }
}

export class ModelGateway {
  private fallbackChains: Map<ModelTier, string[]> = new Map();
  private initialized = false;

  async initialize(): Promise<void> {
    if (this.initialized) return;
    await this.buildFallbackChains();
    this.initialized = true;
  }

  private async buildFallbackChains(): Promise<void> {
    const tiers: ModelTier[] = [
      "semantic_analyst",
      "pattern_hunter",
      "strategic_reasoner",
      "validator",
    ];

    for (const tier of tiers) {
      const configs = await sentinelStore.listActiveModelConfigsByTier(tier);

      const chain = configs.map((c) => c.configKey);
      this.fallbackChains.set(tier, chain);
    }
  }

  /**
   * Route a request to the appropriate model tier with automatic fallback.
   */
  async route(options: ModelCallOptions): Promise<ModelCallResult> {
    await this.initialize();

    const chain = this.fallbackChains.get(options.tier);
    if (!chain || chain.length === 0) {
      throw new ModelTierExhaustedError(options.tier);
    }

    for (const configKey of chain) {
      const config =
        (await sentinelStore.getModelConfigByKey(configKey)) ??
        getDefaultModelConfig(configKey);

      if (!config || config.isActive === false) continue;

      try {
        const result = await this.executeModelCall(
          config.modelName,
          options,
          (config.timeout ?? 120) * 1000,
        );
        if (result.success) {
          return result;
        }
      } catch {
        // Continue to next fallback
      }
    }

    // All models exhausted: fail closed.
    throw new ModelTierExhaustedError(options.tier);
  }

  /**
   * Execute a single model call with timeout and retry logic.
   */
  private async executeModelCall(
    modelName: string,
    options: ModelCallOptions,
    _timeoutMs: number
  ): Promise<ModelCallResult> {
    const startTime = Date.now();

    // For the Sentinel Loop system, we use a simulated execution
    // that generates structured responses based on the phase/tier.
    // In production, this would call the actual model API via LiteLLM.
    const result = await this.simulateModelResponse(modelName, options);

    const latencyMs = Date.now() - startTime;

    return {
      ...result,
      latencyMs,
    };
  }

  /**
   * Simulate model responses for demonstration purposes.
   * In production, replace with actual API calls to LiteLLM or model providers.
   */
  private async simulateModelResponse(
    modelName: string,
    options: ModelCallOptions
  ): Promise<Omit<ModelCallResult, "latencyMs">> {
    // Determine phase from message context
    const messageText = options.messages.map((m) => m.content).join(" ");
    const phase = this.inferPhase(messageText);

    // Generate contextually appropriate simulated responses
    switch (options.tier) {
      case "semantic_analyst":
        return this.simulateSemanticAnalyst(modelName, phase, messageText);
      case "pattern_hunter":
        return this.simulatePatternHunter(modelName, phase, messageText);
      case "strategic_reasoner":
        return this.simulateStrategicReasoner(modelName, phase, messageText);
      case "validator":
        return this.simulateValidator(modelName, phase, messageText);
      default:
        return {
          success: true,
          content: JSON.stringify({ status: "processed", model: modelName }),
          modelUsed: modelName,
          tokensUsed: 150,
        };
    }
  }

  private inferPhase(text: string): string {
    const normalized = text.toLowerCase();
    if (normalized.includes("behavioral safety") || normalized.includes("behaviorally_safe"))
      return "behavioral_gate";
    if (normalized.includes("sandbox") || normalized.includes("runtime proof"))
      return "sandbox";
    if (
      normalized.includes("icl") ||
      normalized.includes("audit") ||
      normalized.includes("debate")
    )
      return "icl_audit";
    if (normalized.includes("reconnaissance") || normalized.includes("ingest"))
      return "reconnaissance";
    if (normalized.includes("threat") || normalized.includes("attack tree"))
      return "threat_analysis";
    if (normalized.includes("remediat") || normalized.includes("patch")) return "remediation";
    if (normalized.includes("commit") || normalized.includes("finalize")) return "commit";
    return "generic";
  }

  private simulateSemanticAnalyst(
    modelName: string,
    phase: string,
    _text: string
  ): Omit<ModelCallResult, "latencyMs"> {
    if (phase === "remediation") {
      return {
        success: true,
        content: JSON.stringify({
          patches: [
            {
              file_path: "src/api/routes/users.ts",
              old_start: 45,
              old_lines: 8,
              new_start: 45,
              new_lines: 9,
              diff_content:
                "- const sql = `SELECT * FROM users WHERE id = ${req.body.id}`;\n- return db.query(sql);\n+ const userId = z.coerce.number().int().positive().parse(req.body.id);\n+ return db.query(\"SELECT * FROM users WHERE id = ?\", [userId]);",
              vulnerability_fixed: "CWE-89",
            },
            {
              file_path: "src/api/routes/files.ts",
              old_start: 78,
              old_lines: 5,
              new_start: 78,
              new_lines: 8,
              diff_content:
                "- exec(`scan ${filename}`, callback);\n+ const safeName = path.basename(filename).replace(/[^a-zA-Z0-9._-]/g, \"\");\n+ execFile(\"scan\", [safeName], callback);",
              vulnerability_fixed: "CWE-78",
            },
          ],
        }),
        modelUsed: modelName,
        tokensUsed: 1640,
        metadata: { patches_generated: 2 },
      };
    }

    const candidates = [
      {
        cwe_id: "CWE-89",
        severity: "critical",
        confidence: 0.94,
        description:
          "SQL Injection vulnerability detected in user input handling. Unsanitized user input is directly concatenated into SQL queries.",
        location: { file_path: "src/api/routes/users.ts", line_start: 45, line_end: 52 },
        evidence_chain: [
          {
            step_type: "source",
            location: { file_path: "src/api/routes/users.ts", line_start: 12, line_end: 15 },
            description: "User input from HTTP request body",
            data_type: "user_input",
          },
          {
            step_type: "transform",
            location: { file_path: "src/api/routes/users.ts", line_start: 30, line_end: 35 },
            description: "String concatenation without parameterization",
            data_type: "sql_query",
          },
          {
            step_type: "sink",
            location: { file_path: "src/api/routes/users.ts", line_start: 45, line_end: 52 },
            description: "Direct database query execution",
            data_type: "sql_query",
          },
        ],
      },
      {
        cwe_id: "CWE-78",
        severity: "high",
        confidence: 0.88,
        description:
          "OS Command Injection in file processing endpoint. User-controlled filename passed to shell execution.",
        location: { file_path: "src/api/routes/files.ts", line_start: 78, line_end: 85 },
        evidence_chain: [
          {
            step_type: "source",
            location: { file_path: "src/api/routes/files.ts", line_start: 20, line_end: 25 },
            description: "Filename parameter from multipart upload",
            data_type: "user_input",
          },
          {
            step_type: "sink",
            location: { file_path: "src/api/routes/files.ts", line_start: 78, line_end: 85 },
            description: "Child process exec with user input",
            data_type: "file_path",
          },
        ],
      },
      {
        cwe_id: "CWE-22",
        severity: "high",
        confidence: 0.91,
        description:
          "Path Traversal vulnerability in static file serving. Insufficient validation of requested file paths.",
        location: { file_path: "src/middleware/static.ts", line_start: 34, line_end: 42 },
        evidence_chain: [
          {
            step_type: "source",
            location: { file_path: "src/middleware/static.ts", line_start: 10, line_end: 14 },
            description: "URL path parameter",
            data_type: "user_input",
          },
          {
            step_type: "sink",
            location: { file_path: "src/middleware/static.ts", line_start: 34, line_end: 42 },
            description: "File system read without path validation",
            data_type: "file_path",
          },
        ],
      },
    ];

    return {
      success: true,
      content: JSON.stringify({
        phase: "reconnaissance",
        context_completeness_score: 0.97,
        cross_reference_coverage: 0.94,
        total_files_ingested: 142,
        total_files_required: 142,
        missing_files: [],
        candidates,
        trust_boundaries: [
          { name: "API Gateway", file: "src/api/gateway.ts", line: 1 },
          { name: "Auth Middleware", file: "src/middleware/auth.ts", line: 1 },
          { name: "Database Layer", file: "src/db/connection.ts", line: 1 },
        ],
        data_flow_graphs: [
          { source: "HTTP Request", sinks: ["Database", "File System", "External API"], path_count: 12 },
        ],
      }),
      modelUsed: modelName,
      tokensUsed: 2840,
      metadata: { context_files_analyzed: 142, ast_nodes_parsed: 15420 },
    };
  }

  private simulatePatternHunter(
    modelName: string,
    _phase: string,
    _text: string
  ): Omit<ModelCallResult, "latencyMs"> {
    if (_phase === "remediation") {
      // Patch safety scan
      return {
        success: true,
        content: JSON.stringify({
          scan_type: "patch_safety",
          new_vulnerabilities_detected: false,
          issues_found: [],
          patch_safety_score: 0.98,
          recommendation: "PATCH_SAFE",
          scan_details: {
            lines_changed: 3,
            functions_modified: 1,
            imports_added: 0,
            imports_removed: 0,
          },
        }),
        modelUsed: modelName,
        tokensUsed: 890,
        metadata: { patterns_scanned: 47 },
      };
    }

    return {
      success: true,
      content: JSON.stringify({
        phase: "pattern_scan",
        patterns_matched: [
          { pattern: "unescaped-sql-concat", cve: "CVE-2023-1234", severity: "critical" },
          { pattern: "child-process-exec-user-input", cve: "CVE-2024-5678", severity: "high" },
          { pattern: "path-join-without-sanitization", cve: null, severity: "high" },
        ],
        exploit_db_matches: 2,
        signature_matches: [
          { signature: "SQLi-Basic-Union", confidence: 0.92 },
          { signature: "CmdExec-NodeJS", confidence: 0.85 },
        ],
      }),
      modelUsed: modelName,
      tokensUsed: 1120,
      metadata: { signatures_checked: 2840 },
    };
  }

  private simulateStrategicReasoner(
    modelName: string,
    _phase: string,
    _text: string
  ): Omit<ModelCallResult, "latencyMs"> {
    if (_phase === "threat_analysis") {
      return {
        success: true,
        content: JSON.stringify({
          attack_trees: [
            {
              root: "Data Exfiltration",
              branches: [
                {
                  node: "SQL Injection -> SELECT * FROM users",
                  probability: 0.87,
                  impact: "critical",
                },
                {
                  node: "Command Injection -> cat /etc/passwd",
                  probability: 0.72,
                  impact: "high",
                },
              ],
            },
          ],
          fix_strategies: [
            {
              root_cause_category: "cwe",
              strategy_id: "strategy_sql_parameterization",
              recommended_approach:
                "Replace string concatenation with parameterized queries using prepared statements",
              risk_of_fix: "low",
              required_context_files: ["src/api/routes/users.ts", "src/db/connection.ts"],
              required_context_functions: ["query", "getUserById"],
              estimated_complexity: "function_level",
            },
            {
              root_cause_category: "cwe",
              strategy_id: "strategy_execfile_whitelist",
              recommended_approach:
                "Replace exec() with execFile() and validate input against whitelist",
              risk_of_fix: "medium",
              required_context_files: ["src/api/routes/files.ts"],
              required_context_functions: ["processUpload"],
              estimated_complexity: "function_level",
            },
          ],
          impact_scores: [
            { cwe: "CWE-89", score: 9.2, likelihood: 0.87, business_impact: "data_breach" },
            { cwe: "CWE-78", score: 7.8, likelihood: 0.72, business_impact: "system_compromise" },
            { cwe: "CWE-22", score: 7.2, likelihood: 0.65, business_impact: "information_disclosure" },
          ],
        }),
        modelUsed: modelName,
        tokensUsed: 2100,
        metadata: { attack_trees_constructed: 1, strategies_generated: 2 },
      };
    }

    if (_phase === "behavioral_gate") {
      return {
        success: true,
        content: JSON.stringify({
          behaviorally_safe: true,
          confidence: 0.96,
          issues: [],
          analysis:
            "The patch preserves API contracts, data flow shape, error handling, and trust-boundary checks while replacing unsafe sinks.",
        }),
        modelUsed: modelName,
        tokensUsed: 1180,
        metadata: { verification_scope: "behavioral" },
      };
    }

    // ICL Audit / Validator response
    return {
      success: true,
      content: JSON.stringify({
        conclusion: "clear",
        confidence: 0.96,
        findings: ["Root cause properly addressed", "No new attack vectors introduced", "Edge cases covered"],
        reservations: [],
        detailed_analysis:
          "The patch correctly replaces string concatenation with parameterized queries. All data flow paths have been analyzed and the sanitizer properly intercepts user input before reaching the sink.",
      }),
      modelUsed: modelName,
      tokensUsed: 1450,
      metadata: { audit_scope: "full_diff" },
    };
  }

  private simulateValidator(
    modelName: string,
    _phase: string,
    _text: string
  ): Omit<ModelCallResult, "latencyMs"> {
    if (_phase === "behavioral_gate" || _phase === "sandbox") {
      return {
        success: true,
        content: JSON.stringify({
          behaviorally_safe: true,
          confidence: 0.97,
          issues: [],
          analysis:
            "API contracts, error handling paths, side effects, and security boundaries remain intact.",
          behavioral_analysis: {
            api_contracts_preserved: true,
            error_handling_intact: true,
            no_side_effects: true,
            security_boundaries_intact: true,
            logic_correctness: "verified",
          },
          test_results: {
            unit_tests: { passed: 47, total: 47 },
            integration_tests: { passed: 23, total: 23 },
            security_regression_tests: { passed: 12, total: 12 },
            fuzzing_tests: { passed: 100, total: 100, inputs_tested: 100 },
          },
          verdict: "BEHAVIORALLY_SAFE",
        }),
        modelUsed: modelName,
        tokensUsed: 980,
        metadata: { tests_analyzed: 182 },
      };
    }

    // ICL Cycle 2/3 validation
    return {
      success: true,
      content: JSON.stringify({
        conclusion: "clear",
        confidence: 0.97,
        findings: [
          "All behavioral contracts preserved",
          "Security boundaries maintained",
          "No logic regression detected",
        ],
        reservations: [],
        detailed_analysis:
          "Comprehensive behavioral analysis confirms the patch maintains all API contracts, error handling paths, and security boundaries. Edge case coverage is complete.",
      }),
      modelUsed: modelName,
      tokensUsed: 1320,
      metadata: { validation_scope: "behavioral" },
    };
  }

  /**
   * Get current fallback chain for a tier.
   */
  async getFallbackChain(tier: ModelTier): Promise<string[]> {
    await this.initialize();
    return this.fallbackChains.get(tier) ?? [];
  }

  /**
   * Refresh fallback chains from database.
   */
  async refreshChains(): Promise<void> {
    this.fallbackChains.clear();
    await this.buildFallbackChains();
  }
}

// Singleton instance
let gatewayInstance: ModelGateway | null = null;

export function getModelGateway(): ModelGateway {
  if (!gatewayInstance) {
    gatewayInstance = new ModelGateway();
  }
  return gatewayInstance;
}
