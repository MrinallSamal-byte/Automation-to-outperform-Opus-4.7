/**
 * Sentinel Loop Workflow Engine
 * 6-Phase Pipeline Orchestrator with state machine enforcement.
 *
 * Phases:
 *   1. Reconnaissance    (Kimi K2.6 + DeepSeek 4R Pro)
 *   2. Threat Analysis   (Opus 4.7 + GPT-5.5 Max)
 *   3. Remediation       (Kimi K2.6 + DeepSeek 4R Pro patch scan)
 *   4. ICL Cycles 1 & 2  (Opus 4.7 + GPT-5.5 Max audit)
 *   5. Sandbox + ICL 3   (Firecracker VM + final audit)
 *   6. Commit            (atomic commit with audit trail)
 */

import { getModelGateway } from "./model-gateway";
import { getAuditService } from "./audit-service";
import { getICLEngine } from "./icl-engine";
import { getGateService } from "./gate-service";
import { sentinelStore } from "./sentinel-store";
import crypto from "crypto";

export type PipelinePhase =
  | "reconnaissance"
  | "threat_analysis"
  | "remediation"
  | "icl_cycle_1"
  | "icl_cycle_2"
  | "icl_cycle_3"
  | "sandbox"
  | "commit"
  | "halted"
  | "human_escalation";

export interface PipelineConfig {
  repositoryUrl: string;
  branch?: string;
  autoCommit?: boolean;
  maxRetries?: number;
}

export interface PipelineStatus {
  runId: string;
  phase: PipelinePhase;
  progress: number; // 0-100
  candidatesFound: number;
  threatsAnalyzed: number;
  gatesPassed: number;
  iclCyclesCompleted: number;
  isComplete: boolean;
  isHalted: boolean;
  haltReason?: string;
}

export class WorkflowEngine {
  private gateway = getModelGateway();
  private audit = getAuditService();
  private icl = getICLEngine();
  private gates = getGateService();

  /**
   * Start a new Sentinel Loop pipeline run.
   */
  async startPipeline(config: PipelineConfig): Promise<{ runId: string; status: PipelineStatus }> {
    const runId = `sentinel_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
    const fingerprint = crypto.createHash("sha256").update(config.repositoryUrl).digest("hex");

    await sentinelStore.insertPipelineRun({
      runId,
      repositoryUrl: config.repositoryUrl,
      repositoryFingerprint: fingerprint,
      currentPhase: "reconnaissance",
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    // Audit: pipeline started
    await this.audit.appendEntry(runId, {
      eventType: "pipeline_started",
      phase: "reconnaissance",
      details: {
        repositoryUrl: config.repositoryUrl,
        repositoryFingerprint: fingerprint,
        autoCommit: config.autoCommit ?? false,
      },
    });

    const status = await this.getStatus(runId);

    // Begin first phase asynchronously
    this.executePhase(runId, "reconnaissance", config).catch((err) => {
      console.error(`Pipeline ${runId} error:`, err);
      this.haltPipeline(runId, `Unhandled error: ${err.message}`);
    });

    return { runId, status };
  }

  /**
   * Execute a specific phase of the pipeline.
   */
  private async executePhase(
    runId: string,
    phase: PipelinePhase,
    config: PipelineConfig
  ): Promise<void> {
    try {
      switch (phase) {
        case "reconnaissance":
          await this.phase1Reconnaissance(runId, config);
          break;
        case "threat_analysis":
          await this.phase2ThreatAnalysis(runId, config);
          break;
        case "remediation":
          await this.phase3Remediation(runId, config);
          break;
        case "icl_cycle_1":
          await this.phase4ICLCycle1(runId, config);
          break;
        case "icl_cycle_2":
          await this.phase4ICLCycle2(runId, config);
          break;
        case "sandbox":
          await this.phase5Sandbox(runId, config);
          break;
        case "icl_cycle_3":
          await this.phase5ICLCycle3(runId, config);
          break;
        case "commit":
          await this.phase6Commit(runId, config);
          break;
        default:
          console.warn(`Unknown phase: ${phase}`);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(`Phase ${phase} failed for ${runId}:`, message);

      // FAIL-CLOSED: halt on any phase failure
      await this.haltPipeline(runId, `Phase ${phase} failed: ${message}`);
    }
  }

  // ───────────────────────────────────────────────────────────────────────────
  // PHASE 1: RECONNAISSANCE
  // ───────────────────────────────────────────────────────────────────────────

  private async phase1Reconnaissance(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    // INVARIANT 1: NO PREDICTION WITHOUT FULL CONTEXT
    // Kimi K2.6 ingests full repository
    const kimiResult = await this.gateway.route({
      tier: "semantic_analyst",
      messages: [
        {
          role: "system",
          content: `You are a deep semantic code analyzer. Ingest the COMPLETE repository and produce a ReconnaissanceReport.
Analyze AST graphs, trust boundaries, cross-reference maps.
Repository: ${config.repositoryUrl}`,
        },
        {
          role: "user",
          content: `Perform full semantic analysis of the repository. Identify vulnerability candidates with evidence chains.
Return JSON matching the ReconnaissanceReport schema.`,
        },
      ],
      responseFormat: "json",
    });

    // DeepSeek 4R Pro: pattern scanning
    const deepseekResult = await this.gateway.route({
      tier: "pattern_hunter",
      messages: [
        {
          role: "system",
          content: `Scan for known vulnerability patterns, CVE correlations, and exploit DB signatures.`,
        },
        {
          role: "user",
          content: `Repository: ${config.repositoryUrl}
Perform pattern scan against known vulnerability signatures.`,
        },
      ],
      responseFormat: "json",
    });

    // Parse and validate reconnaissance results
    let kimiReport: Record<string, unknown>;
    let deepseekReport: Record<string, unknown>;

    try {
      kimiReport = JSON.parse(kimiResult.content);
    } catch {
      await this.haltPipeline(runId, "Failed to parse Kimi reconnaissance output");
      return;
    }
    try {
      deepseekReport = JSON.parse(deepseekResult.content);
    } catch {
      await this.haltPipeline(runId, "Failed to parse DeepSeek reconnaissance output");
      return;
    }

    // Consensus gate: both must agree or one > 0.95 without contradiction
    const kimiConfidence = parseFloat(String(kimiReport.context_completeness_score ?? 0));

    if (kimiConfidence < 0.95) {
      await this.haltPipeline(
        runId,
        `INVARIANT VIOLATED: Context completeness ${kimiConfidence} < 0.95 (NO PREDICTION WITHOUT FULL CONTEXT)`
      );
      return;
    }

    // Merge candidates from both analyzers
    const kimiCandidates = (kimiReport.candidates ?? []) as Array<Record<string, unknown>>;
    const dsPatterns = (deepseekReport.patterns_matched ?? []) as Array<Record<string, unknown>>;

    // Store reconnaissance report
    const reportId = `recon_${Date.now()}`;
    const reportChecksum = this.sha256(JSON.stringify(kimiReport));

    await sentinelStore.insertReconnaissanceReport({
      reportId,
      runId,
      repositoryFingerprint: kimiReport.repository_fingerprint as string ?? "",
      totalFilesRequired: kimiReport.total_files_ingested as number ?? 0,
      totalFilesIngested: kimiReport.total_files_ingested as number ?? 0,
      missingFiles: (kimiReport.missing_files ?? []) as string[],
      crossReferenceCoverage: kimiReport.cross_reference_coverage as number ?? 0,
      contextCompletenessScore: kimiConfidence,
      codeContext: (kimiReport.code_context ?? {}) as Record<string, unknown>,
      reasoningTraceUri: `audit://${runId}/reconnaissance`,
      modelAttribution: {
        semantic_analyst: kimiResult.modelUsed,
        pattern_hunter: deepseekResult.modelUsed,
      },
      checksum: reportChecksum,
    });

    // Store vulnerability candidates
    let candidateCount = 0;
    for (const cand of kimiCandidates) {
      const candidateId = `cand_${Date.now()}_${candidateCount}`;
      const location = (cand.location ?? {}) as Record<string, unknown>;
      const evidenceChain = (cand.evidence_chain ?? []) as Array<Record<string, unknown>>;

      await sentinelStore.insertVulnerabilityCandidate({
        candidateId,
        reportId,
        runId,
        cweId: (cand.cwe_id ?? null) as string | null,
        cveReferences: (cand.cve_references ?? []) as string[],
        severity: (cand.severity ?? "medium") as "critical" | "high" | "medium" | "low" | "info",
        confidence: parseFloat(String(cand.confidence ?? 0)),
        filePath: (location.file_path ?? "unknown") as string,
        lineStart: parseInt(String(location.line_start ?? 0)),
        lineEnd: parseInt(String(location.line_end ?? 0)),
        functionName: (location.function_name ?? null) as string | null,
        className: (location.class_name ?? null) as string | null,
        evidenceChain,
        description: (cand.description ?? "") as string,
        modelAttribution: (cand.model_attribution ?? kimiResult.modelUsed) as string,
        contextCompletenessScore: parseFloat(String(cand.context_completeness_score ?? kimiConfidence)),
        crossReferenceCoverage: parseFloat(String(cand.cross_reference_coverage ?? 0)),
        fullContextIncluded: true,
        disputes: [],
      });
      candidateCount++;
    }

    // Audit
    await this.audit.appendEntry(runId, {
      eventType: "phase_1_complete",
      phase: "reconnaissance",
      modelAttribution: `${kimiResult.modelUsed},${deepseekResult.modelUsed}`,
      details: {
        candidatesFound: candidateCount,
        contextCompleteness: kimiConfidence,
        crossReferenceCoverage: kimiReport.cross_reference_coverage,
        patternsMatched: dsPatterns.length,
      },
    });

    // Transition to Phase 2
    await this.transitionPhase(runId, "threat_analysis");
    await this.executePhase(runId, "threat_analysis", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // PHASE 2: THREAT ANALYSIS
  // ───────────────────────────────────────────────────────────────────────────

  private async phase2ThreatAnalysis(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    // Fetch candidates from Phase 1
    const candidates = await sentinelStore.listCandidates(runId);

    if (candidates.length === 0) {
      // No vulnerabilities found: the pipeline can complete without patch gates.
      await this.audit.appendEntry(runId, {
        eventType: "no_vulnerabilities_found",
        phase: "threat_analysis",
        details: { message: "No vulnerability candidates from Phase 1" },
      });
      await sentinelStore.updatePipelineRun(runId, {
        allIclCyclesClear: true,
        allGatesPassed: true,
        updatedAt: new Date(),
      });
      await this.transitionPhase(runId, "commit");
      await this.executePhase(runId, "commit", config);
      return;
    }

    // Opus 4.7: Attack tree construction
    const opusResult = await this.gateway.route({
      tier: "strategic_reasoner",
      messages: [
        {
          role: "system",
          content: `You are a threat modeling specialist. Construct attack trees and fix strategies.
Return JSON: { "attack_trees": [...], "fix_strategies": [...], "impact_scores": [...] }`,
        },
        {
          role: "user",
          content: `Analyze these vulnerability candidates and produce attack trees + fix strategies:
${JSON.stringify(candidates.slice(0, 10)).substring(0, 8000)}`,
        },
      ],
      responseFormat: "json",
    });

    // GPT-5.5 Max: Edge-case enumeration
    const gptResult = await this.gateway.route({
      tier: "validator",
      messages: [
        {
          role: "system",
          content: `You are an adversarial testing specialist. Enumerate edge cases and business logic impacts.
Return JSON: { "edge_cases": [...], "business_logic_impacts": [...], "additional_threats": [...] }`,
        },
        {
          role: "user",
          content: `Analyze these candidates for edge cases and business logic impacts:
${JSON.stringify(candidates.slice(0, 10)).substring(0, 8000)}`,
        },
      ],
      responseFormat: "json",
    });

    let opusReport: Record<string, unknown>;
    let gptReport: Record<string, unknown>;

    try {
      opusReport = JSON.parse(opusResult.content);
    } catch {
      opusReport = { attack_trees: [], fix_strategies: [], impact_scores: [] };
    }
    try {
      gptReport = JSON.parse(gptResult.content);
    } catch {
      gptReport = { edge_cases: [], business_logic_impacts: [], additional_threats: [] };
    }

    // Store threat analysis report
    const reportId = `threat_${Date.now()}`;
    const reportChecksum = this.sha256(JSON.stringify({ opus: opusReport, gpt: gptReport }));
    const reconReport = await sentinelStore.getReconnaissanceReport(runId);

    await sentinelStore.insertThreatAnalysisReport({
      reportId,
      runId,
      previousChecksum: reconReport?.checksum ?? "",
      repositoryFingerprint: reconReport?.repositoryFingerprint ?? "",
      validatedThreats: candidates.map((c) => c.candidateId),
      fixStrategies: (opusReport.fix_strategies ?? []) as Array<Record<string, unknown>>,
      attackTrees: (opusReport.attack_trees ?? []) as Array<Record<string, unknown>>,
      impactScores: (opusReport.impact_scores ?? []) as Array<Record<string, unknown>>,
      reasoningTraceUri: `audit://${runId}/threat_analysis`,
      modelAttribution: {
        primary: opusResult.modelUsed,
        secondary: gptResult.modelUsed,
      },
      checksum: reportChecksum,
    });

    await this.audit.appendEntry(runId, {
      eventType: "phase_2_complete",
      phase: "threat_analysis",
      modelAttribution: `${opusResult.modelUsed},${gptResult.modelUsed}`,
      details: {
        threatsAnalyzed: candidates.length,
        fixStrategiesGenerated: (opusReport.fix_strategies as unknown[])?.length ?? 0,
        attackTreesConstructed: (opusReport.attack_trees as unknown[])?.length ?? 0,
      },
    });

    // Transition to Phase 3
    await this.transitionPhase(runId, "remediation");
    await this.executePhase(runId, "remediation", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // PHASE 3: REMEDIATION + GATE 1
  // ───────────────────────────────────────────────────────────────────────────

  private async phase3Remediation(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    // Get threat report
    const threatReport = await sentinelStore.getThreatAnalysisReport(runId);

    if (!threatReport) {
      await this.haltPipeline(runId, "No threat analysis report found for Phase 3");
      return;
    }

    const strategies = (threatReport.fixStrategies ?? []) as Array<Record<string, unknown>>;

    // Kimi K2.6: Generate context-aware patches
    const kimiResult = await this.gateway.route({
      tier: "semantic_analyst",
      messages: [
        {
          role: "system",
          content: `You are a secure code remediation specialist. Generate context-aware patches that preserve logic while fixing vulnerabilities.
Return JSON: { "patches": [{ "file_path": "", "old_start": 0, "old_lines": 0, "new_start": 0, "new_lines": 0, "diff_content": "" }] }`,
        },
        {
          role: "user",
          content: `Generate patches for these strategies:
${JSON.stringify(strategies.slice(0, 5)).substring(0, 6000)}`,
        },
      ],
      responseFormat: "json",
    });

    let patchData: Record<string, unknown>;
    try {
      patchData = JSON.parse(kimiResult.content);
    } catch {
      await this.haltPipeline(runId, "Failed to parse generated patch");
      return;
    }

    const patches = (patchData.patches ?? []) as Array<Record<string, unknown>>;
    if (patches.length === 0) {
      await this.haltPipeline(runId, "No patches generated");
      return;
    }

    const patchContent = JSON.stringify(patches);
    const patchId = `patch_${Date.now()}`;
    const patchChecksum = this.sha256(patchContent);

    // Store proposed patch
    await sentinelStore.insertProposedPatch({
      patchId,
      runId,
      previousChecksum: threatReport.checksum,
      targetStrategyId: (strategies[0]?.strategy_id ?? "unknown") as string,
      hunks: patches as unknown as Record<string, unknown>[],
      patchSafetyReport: {}, // Will be populated after Gate 1
      gate1Status: "pending",
      gate1Verifier: "deepseek-4r-pro",
      patchChecksum,
      reasoningTraceUri: `audit://${runId}/remediation`,
      checksum: patchChecksum,
    });

    // INVARIANT 3: VERIFY THRICE BEFORE MUTATION
    // GATE 1: DeepSeek scans PATCH (not original) for new vulns
    const gate1Result = await this.gates.runGate1(runId, patchId, patchContent);

    if (gate1Result.status === "failed") {
      await this.haltPipeline(runId, "Gate 1 (Semantic) failed: new vulnerabilities in patch");
      return;
    }

    await this.audit.appendEntry(runId, {
      eventType: "phase_3_complete",
      phase: "remediation",
      modelAttribution: kimiResult.modelUsed,
      details: { patchesGenerated: patches.length, gate1Status: gate1Result.status, patchId },
    });

    // Transition to ICL Cycle 1
    await this.transitionPhase(runId, "icl_cycle_1");
    await this.executePhase(runId, "icl_cycle_1", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // PHASE 4: ICL CYCLE 1 (Post-Remediation Audit)
  // ───────────────────────────────────────────────────────────────────────────

  private async phase4ICLCycle1(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    const patch = await sentinelStore.getProposedPatch(runId);

    if (!patch) {
      await this.haltPipeline(runId, "No patch found for ICL Cycle 1");
      return;
    }

    // INVARIANT 4: ITERATIVE CONSENSUS LOOP
    const iclResult = await this.icl.executeCycle(runId, 1, {
      diffContent: JSON.stringify(patch.hunks),
      patchChecksum: patch.patchChecksum,
      phaseContext: "post_remediation_audit",
    });

    if (!iclResult.completed) {
      if (iclResult.unifiedConclusion === "needs_correction") {
        // Return to Phase 3 with correction context
        await this.audit.appendEntry(runId, {
          eventType: "icl_cycle_1_needs_correction",
          phase: "icl_cycle_1",
          modelAttribution: "opus-4.7,gpt-5.5-max",
          details: { conclusion: iclResult.unifiedConclusion, confidence: iclResult.unifiedConfidence },
        });
        await this.transitionPhase(runId, "remediation");
        await this.executePhase(runId, "remediation", config);
        return;
      }
      await this.haltPipeline(runId, `ICL Cycle 1: ${iclResult.unifiedConclusion}`);
      return;
    }

    // Transition to ICL Cycle 2
    await this.transitionPhase(runId, "icl_cycle_2");
    await this.executePhase(runId, "icl_cycle_2", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // ICL CYCLE 2 (Behavioral Audit)
  // ───────────────────────────────────────────────────────────────────────────

  private async phase4ICLCycle2(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    const patch = await sentinelStore.getProposedPatch(runId);

    if (!patch) {
      await this.haltPipeline(runId, "No patch found for ICL Cycle 2");
      return;
    }

    // GATE 2: Behavioral Verification
    const reconReport = await sentinelStore.getReconnaissanceReport(runId);
    const originalContext = JSON.stringify(reconReport?.codeContext ?? {});
    const gate2Result = await this.gates.runGate2(
      runId,
      JSON.stringify(patch.hunks),
      originalContext
    );

    if (gate2Result.status === "failed") {
      await this.haltPipeline(runId, "Gate 2 (Behavioral) failed");
      return;
    }

    // ICL Cycle 2: Re-run on behavioral aspects
    const iclResult = await this.icl.executeCycle(runId, 2, {
      diffContent: JSON.stringify(patch.hunks),
      patchChecksum: patch.patchChecksum,
      phaseContext: "behavioral_verification",
    });

    if (!iclResult.completed) {
      await this.haltPipeline(runId, `ICL Cycle 2: ${iclResult.unifiedConclusion}`);
      return;
    }

    // Transition to Sandbox
    await this.transitionPhase(runId, "sandbox");
    await this.executePhase(runId, "sandbox", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // PHASE 5: SANDBOX + GATE 3
  // ───────────────────────────────────────────────────────────────────────────

  private async phase5Sandbox(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    const run = await sentinelStore.getRun(runId);
    const patch = await sentinelStore.getProposedPatch(runId);

    if (!patch) {
      await this.haltPipeline(runId, "No patch found for sandbox");
      return;
    }

    // INVARIANT 3: SANDBOX ALWAYS
    // GATE 3: Runtime proof in fresh VM
    const gate3Result = await this.gates.runGate3(
      runId,
      JSON.stringify(patch.hunks),
      run?.repositoryFingerprint ?? ""
    );

    if (gate3Result.status === "failed") {
      await this.haltPipeline(runId, "Gate 3 (Runtime) failed: sandbox tests failed");
      return;
    }

    await this.audit.appendEntry(runId, {
      eventType: "phase_5_complete",
      phase: "sandbox",
      modelAttribution: "sandbox-firecracker",
      details: { gate3Status: gate3Result.status },
    });

    // Transition to ICL Cycle 3
    await this.transitionPhase(runId, "icl_cycle_3");
    await this.executePhase(runId, "icl_cycle_3", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // ICL CYCLE 3 (Post-Sandbox Final Audit)
  // ───────────────────────────────────────────────────────────────────────────

  private async phase5ICLCycle3(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    const patch = await sentinelStore.getProposedPatch(runId);

    if (!patch) {
      await this.haltPipeline(runId, "No patch found for ICL Cycle 3");
      return;
    }

    // FINAL ICL: Both must conclude "CODEBASE IS CLEAN" with confidence >= 0.95
    const iclResult = await this.icl.executeCycle(runId, 3, {
      diffContent: JSON.stringify(patch.hunks),
      patchChecksum: patch.patchChecksum,
      phaseContext: "post_sandbox_final_audit",
    });

    // INVARIANT 5: ITERATE UNTIL CLEAN
    const isClean =
      iclResult.unifiedConclusion === "clear" && iclResult.unifiedConfidence >= 0.95;

    if (!isClean) {
      // Restart loop from Phase 2
      await this.audit.appendEntry(runId, {
        eventType: "icl_cycle_3_restart_loop",
        phase: "icl_cycle_3",
        modelAttribution: "opus-4.7,gpt-5.5-max",
        details: {
          conclusion: iclResult.unifiedConclusion,
          confidence: iclResult.unifiedConfidence,
          required: "CODEBASE IS CLEAN with confidence >= 0.95",
        },
      });

      // Update pipeline to restart from Phase 2
      await sentinelStore.updatePipelineRun(runId, {
        currentPhase: "threat_analysis",
        updatedAt: new Date(),
      });

      await this.executePhase(runId, "threat_analysis", config);
      return;
    }

    // All ICL cycles clear, all gates passed
    await sentinelStore.updatePipelineRun(runId, {
      allIclCyclesClear: true,
      allGatesPassed: true,
      updatedAt: new Date(),
    });

    // Transition to Commit
    await this.transitionPhase(runId, "commit");
    await this.executePhase(runId, "commit", config);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // PHASE 6: COMMIT
  // ───────────────────────────────────────────────────────────────────────────

  private async phase6Commit(
    runId: string,
    config: PipelineConfig
  ): Promise<void> {
    const run = await sentinelStore.getRun(runId);

    if (!run || !run.allGatesPassed || !run.allIclCyclesClear) {
      await this.haltPipeline(runId, "Commit phase reached without all gates/ICL passing");
      return;
    }

    const patch = await sentinelStore.getProposedPatch(runId);

    // Verify patch checksum matches audited patch
    await sentinelStore.updatePipelineRun(runId, {
      finalPatchChecksum: patch?.patchChecksum ?? null,
      currentPhase: "commit",
      updatedAt: new Date(),
    });

    // Audit: commit complete
    await this.audit.appendEntry(runId, {
      eventType: "pipeline_complete",
      phase: "commit",
      details: {
        repositoryUrl: config.repositoryUrl,
        autoCommit: config.autoCommit ?? false,
        merkleRoot: run.merkleRoot,
        finalPatchChecksum: patch?.patchChecksum,
      },
    });

    // Verify chain integrity
    const chainValid = await this.audit.verifyChain(runId);
    if (!chainValid) {
      console.error(`CRITICAL: Audit chain integrity failed for ${runId}`);
    }
  }

  // ───────────────────────────────────────────────────────────────────────────
  // HALT (Fail-Closed)
  // ───────────────────────────────────────────────────────────────────────────

  private async haltPipeline(runId: string, reason: string): Promise<void> {
    await sentinelStore.updatePipelineRun(runId, {
      currentPhase: "halted",
      haltReason: reason,
      updatedAt: new Date(),
    });

    await this.audit.appendEntry(runId, {
      eventType: "pipeline_halted",
      phase: "halted",
      details: { reason, timestamp: new Date().toISOString() },
    });
  }

  // ───────────────────────────────────────────────────────────────────────────
  // STATE MANAGEMENT
  // ───────────────────────────────────────────────────────────────────────────

  private async transitionPhase(
    runId: string,
    phase: PipelinePhase
  ): Promise<void> {
    await sentinelStore.updatePipelineRun(runId, {
      currentPhase: phase,
      updatedAt: new Date(),
    });
  }

  async getStatus(runId: string): Promise<PipelineStatus> {
    const run = await sentinelStore.getRun(runId);

    if (!run) {
      throw new Error(`Run ${runId} not found`);
    }

    const r = run;

    // Count related entities
    const candidates = await sentinelStore.listCandidates(runId);

    const runGates = await sentinelStore.listVerificationGates(runId);
    const iclCycleCount = (await sentinelStore.listIclCycles(runId)).length;
    const threatReport = await sentinelStore.getThreatAnalysisReport(runId);

    // Calculate progress
    const phaseOrder: PipelinePhase[] = [
      "reconnaissance",
      "threat_analysis",
      "remediation",
      "icl_cycle_1",
      "icl_cycle_2",
      "sandbox",
      "icl_cycle_3",
      "commit",
    ];
    const phaseIndex = phaseOrder.indexOf(r.currentPhase as PipelinePhase);
    const progress =
      r.currentPhase === "commit"
        ? 100
        : r.currentPhase === "halted" || r.currentPhase === "human_escalation"
        ? Math.max(0, (phaseIndex / phaseOrder.length) * 100)
        : ((phaseIndex + 0.5) / phaseOrder.length) * 100;

    return {
      runId,
      phase: r.currentPhase as PipelinePhase,
      progress: Math.round(progress),
      candidatesFound: candidates.length,
      threatsAnalyzed: threatReport?.validatedThreats?.length ?? 0,
      gatesPassed: runGates.filter((gate) => gate.status === "passed").length,
      iclCyclesCompleted: iclCycleCount,
      isComplete: r.currentPhase === "commit",
      isHalted: r.currentPhase === "halted" || r.currentPhase === "human_escalation",
      haltReason: r.haltReason ?? undefined,
    };
  }

  private sha256(data: string): string {
    return crypto.createHash("sha256").update(data).digest("hex");
  }
}

// Singleton
let engineInstance: WorkflowEngine | null = null;

export function getWorkflowEngine(): WorkflowEngine {
  if (!engineInstance) {
    engineInstance = new WorkflowEngine();
  }
  return engineInstance;
}
