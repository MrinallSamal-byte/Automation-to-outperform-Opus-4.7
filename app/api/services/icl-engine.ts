/**
 * Sentinel Loop ICL Engine
 * Iterative Consensus Loop: manages independent audits, debates, and convergence
 * between two strategic reasoning models (Opus 4.7 and GPT-5.5 Max).
 */

import { getModelGateway, type ModelCallResult } from "./model-gateway";
import { getAuditService } from "./audit-service";
import { sentinelStore } from "./sentinel-store";

export type ICLConclusion =
  | "clear"
  | "new_issue_found"
  | "partial_fix"
  | "reject"
  | "uncertain"
  | "needs_correction"
  | "human_escalation";

export interface ICLArgument {
  claim: string;
  evidence: string;
  affectedFiles: string[];
  dataFlowSnippet?: string;
  lineReferences: number[];
}

export interface ICLRound {
  roundNumber: number;
  opusArguments: ICLArgument[];
  gptArguments: ICLArgument[];
  opusRebuttal?: string;
  gptRebuttal?: string;
}

export interface ICLResult {
  cycleId: string;
  cycleNumber: number;
  unifiedConclusion: ICLConclusion;
  unifiedConfidence: number;
  opusConclusion: ICLConclusion;
  gptConclusion: ICLConclusion;
  debateRounds: ICLRound[];
  completed: boolean;
  timestamp: Date;
}

export class ICLEngine {
  private gateway = getModelGateway();
  private audit = getAuditService();

  /**
   * Execute an ICL cycle: two models independently audit, then debate if they disagree.
   * Convergence requires unified confidence >= 0.95 for "clear".
   */
  async executeCycle(
    runId: string,
    cycleNumber: number,
    context: {
      diffContent: string;
      patchChecksum: string;
      phaseContext: string;
      previousReports?: Record<string, unknown>;
    }
  ): Promise<ICLResult> {
    const cycleId = `icl_${cycleNumber}_${Date.now()}`;

    // ─── PHASE 1: Independent Audits ──────────────────────────────────────────

    const opusResult = await this.runIndependentAudit(
      "strategic_reasoner_primary",
      context,
      "opus"
    );

    const gptResult = await this.runIndependentAudit(
      "strategic_reasoner_secondary",
      context,
      "gpt"
    );

    // Parse conclusions
    const opusConclusion = this.parseConclusion(opusResult.content);
    const gptConclusion = this.parseConclusion(gptResult.content);
    const opusConfidence = this.parseConfidence(opusResult.content);
    const gptConfidence = this.parseConfidence(gptResult.content);

    // ─── PHASE 2: Debate if Disagreement ─────────────────────────────────────

    const debateRounds: ICLRound[] = [];
    let unifiedConclusion: ICLConclusion;
    let unifiedConfidence: number;

    const agreement = this.checkAgreement(opusConclusion, gptConclusion);

    if (agreement) {
      // Fast path: both agree
      unifiedConclusion = opusConclusion;
      unifiedConfidence = Math.min(opusConfidence, gptConfidence);
    } else {
      // Debate required
      const debateResult = await this.runDebate(
        context,
        opusResult,
        gptResult,
        opusConclusion,
        gptConclusion
      );
      debateRounds.push(...debateResult.rounds);

      const convergence = await this.attemptConvergence(
        context,
        debateResult,
        cycleNumber
      );
      unifiedConclusion = convergence.conclusion;
      unifiedConfidence = convergence.confidence;
    }

    // ─── PHASE 3: Record and Return ──────────────────────────────────────────

    const completed = unifiedConclusion === "clear" && unifiedConfidence >= 0.95;

    const storedOpusConclusion =
      opusConclusion === "needs_correction" || opusConclusion === "human_escalation"
        ? "uncertain"
        : opusConclusion;
    const storedGptConclusion =
      gptConclusion === "needs_correction" || gptConclusion === "human_escalation"
        ? "uncertain"
        : gptConclusion;
    const storedUnifiedConclusion =
      this.toStoredUnifiedConclusion(unifiedConclusion);

    await sentinelStore.insertIclCycle({
      cycleId,
      runId,
      cycleNumber,
      auditors: ["opus-4.7", "gpt-5.5-max"],
      mode: debateRounds.length > 0 ? "debate" : "independent",
      opusInitialConclusion: storedOpusConclusion,
      gptInitialConclusion: storedGptConclusion,
      debateRounds: debateRounds as unknown as Record<string, unknown>[],
      unifiedConclusion: storedUnifiedConclusion,
      unifiedConfidence,
      checksumOfAuditedDiff: context.patchChecksum,
      completedAt: completed ? new Date() : null,
    });

    // Audit trail
    await this.audit.appendEntry(runId, {
      eventType: "icl_cycle_completed",
      phase: `icl_cycle_${cycleNumber}`,
      modelAttribution: "opus-4.7,gpt-5.5-max",
      details: {
        cycleId,
        cycleNumber,
        unifiedConclusion,
        unifiedConfidence,
        opusConclusion,
        gptConclusion,
        debateRoundsCount: debateRounds.length,
        completed,
      },
    });

    return {
      cycleId,
      cycleNumber,
      unifiedConclusion,
      unifiedConfidence,
      opusConclusion,
      gptConclusion,
      debateRounds,
      completed,
      timestamp: new Date(),
    };
  }

  /**
   * Run an independent audit with a single model.
   */
  private async runIndependentAudit(
    _configKey: string,
    context: { diffContent: string; phaseContext: string; previousReports?: Record<string, unknown> },
    _modelLabel: string
  ): Promise<ModelCallResult> {
    const tier = _configKey.includes("reasoner")
      ? "strategic_reasoner"
      : "validator";

    return this.gateway.route({
      tier: tier as "strategic_reasoner" | "validator",
      messages: [
        {
          role: "system",
          content: `You are a security audit specialist. Review the following code diff and provide your conclusion.
Your response MUST be valid JSON with this structure:
{
  "conclusion": "clear|new_issue_found|partial_fix|reject|uncertain",
  "confidence": 0.0-1.0,
  "findings": ["string"],
  "reservations": ["string"],
  "detailed_analysis": "string"
}`,
        },
        {
          role: "user",
          content: `Context: ${context.phaseContext}

Code diff to audit:
${context.diffContent.substring(0, 8000)}

${context.previousReports ? `Previous reports: ${JSON.stringify(context.previousReports).substring(0, 2000)}` : ""}

Provide your independent audit conclusion.`,
        },
      ],
      responseFormat: "json",
    });
  }

  /**
   * Run debate between two models when they disagree.
   */
  private async runDebate(
    context: { diffContent: string; phaseContext: string },
    opusResult: ModelCallResult,
    gptResult: ModelCallResult,
    opusConclusion: ICLConclusion,
    gptConclusion: ICLConclusion
  ): Promise<{ rounds: ICLRound[] }> {
    const rounds: ICLRound[] = [];
    let currentRound = 1;
    const maxRounds = 3;

    while (currentRound <= maxRounds) {
      // Each model presents arguments
      const opusArgs = await this.presentArguments(
        "strategic_reasoner_primary",
        context,
        opusResult,
        opusConclusion,
        gptConclusion,
        currentRound
      );

      const gptArgs = await this.presentArguments(
        "strategic_reasoner_secondary",
        context,
        gptResult,
        gptConclusion,
        opusConclusion,
        currentRound
      );

      // Rebuttal phase
      const opusRebuttal = await this.presentRebuttal(
        "strategic_reasoner_primary",
        gptArgs,
        currentRound
      );

      const gptRebuttal = await this.presentRebuttal(
        "strategic_reasoner_secondary",
        opusArgs,
        currentRound
      );

      rounds.push({
        roundNumber: currentRound,
        opusArguments: opusArgs,
        gptArguments: gptArgs,
        opusRebuttal,
        gptRebuttal,
      });

      currentRound++;
    }

    return { rounds };
  }

  /**
   * Attempt to converge on a unified conclusion after debate.
   */
  private async attemptConvergence(
    context: { diffContent: string; phaseContext: string },
    debateResult: { rounds: ICLRound[] },
    _cycleNumber: number
  ): Promise<{ conclusion: ICLConclusion; confidence: number }> {
    // Use Opus as arbiter for final convergence
    const arbiterResult = await this.gateway.route({
      tier: "strategic_reasoner",
      messages: [
        {
          role: "system",
          content: `You are the final arbiter in a security audit debate. Review the arguments from both sides and produce a unified conclusion.
Your response MUST be valid JSON:
{
  "conclusion": "clear|needs_correction|reject|human_escalation",
  "confidence": 0.0-1.0,
  "reasoning": "string"
}`,
        },
        {
          role: "user",
          content: `Context: ${context.phaseContext}

Debate rounds:
${JSON.stringify(debateResult.rounds).substring(0, 6000)}

As the arbiter, provide the unified conclusion.`,
        },
      ],
      responseFormat: "json",
    });

    const conclusion = this.parseConclusion(arbiterResult.content);
    const confidence = this.parseConfidence(arbiterResult.content);

    return { conclusion, confidence };
  }

  /**
   * Present arguments for a position.
   */
  private async presentArguments(
    _configKey: string,
    context: { diffContent: string; phaseContext: string },
    ownResult: ModelCallResult,
    ownConclusion: ICLConclusion,
    opponentConclusion: ICLConclusion,
    round: number
  ): Promise<ICLArgument[]> {
    const result = await this.gateway.route({
      tier: "strategic_reasoner",
      messages: [
        {
          role: "system",
          content: `Present your arguments for round ${round} of the audit debate.
Your response MUST be valid JSON with an array of arguments:
{
  "arguments": [
    {
      "claim": "string",
      "evidence": "string",
      "affectedFiles": ["string"],
      "dataFlowSnippet": "string",
      "lineReferences": [number]
    }
  ]
}`,
        },
        {
          role: "user",
          content: `Your conclusion: ${ownConclusion}
Opponent conclusion: ${opponentConclusion}
Context: ${context.phaseContext}
Your previous analysis: ${ownResult.content.substring(0, 3000)}

Present your arguments for round ${round}.`,
        },
      ],
      responseFormat: "json",
    });

    try {
      const parsed = JSON.parse(result.content);
      return (parsed.arguments || []) as ICLArgument[];
    } catch {
      return [];
    }
  }

  /**
   * Present a rebuttal to opponent arguments.
   */
  private async presentRebuttal(
    _configKey: string,
    opponentArgs: ICLArgument[],
    round: number
  ): Promise<string> {
    const result = await this.gateway.route({
      tier: "strategic_reasoner",
      messages: [
        {
          role: "system",
          content: `Provide a rebuttal to the opponent's arguments. Be concise and focused on security-critical points.`,
        },
        {
          role: "user",
          content: `Round ${round} opponent arguments:
${JSON.stringify(opponentArgs).substring(0, 3000)}

Provide your rebuttal.`,
        },
      ],
      responseFormat: "text",
    });

    return result.content.substring(0, 2000);
  }

  /**
   * Check if two conclusions represent agreement.
   */
  private checkAgreement(a: ICLConclusion, b: ICLConclusion): boolean {
    // Both "clear" = agreement
    if (a === "clear" && b === "clear") return true;
    // Both find issues = agreement (on issue existence)
    if (a !== "clear" && b !== "clear" && a === b) return true;
    // One uncertain and other clear = partial agreement
    if ((a === "uncertain" && b === "clear") || (a === "clear" && b === "uncertain"))
      return true;
    return false;
  }

  /**
   * Parse conclusion from model response.
   */
  private parseConclusion(content: string): ICLConclusion {
    try {
      const parsed = JSON.parse(content);
      const conclusion = String(parsed.conclusion || parsed.status || "").toLowerCase();

      const validConclusions: ICLConclusion[] = [
        "clear",
        "new_issue_found",
        "partial_fix",
        "reject",
        "uncertain",
        "needs_correction",
        "human_escalation",
      ];

      if (validConclusions.includes(conclusion as ICLConclusion)) {
        return conclusion as ICLConclusion;
      }
    } catch {
      // Try regex extraction
      if (content.includes("CODEBASE IS CLEAN") || content.includes("clear")) return "clear";
      if (content.includes("needs_correction") || content.includes("needs correction"))
        return "needs_correction";
      if (content.includes("new_issue") || content.includes("new issue")) return "new_issue_found";
      if (content.includes("partial_fix") || content.includes("partial")) return "partial_fix";
      if (content.includes("human_escalation") || content.includes("escalat"))
        return "human_escalation";
      if (content.includes("reject")) return "reject";
    }
    return "uncertain";
  }

  /**
   * Parse confidence from model response.
   */
  private parseConfidence(content: string): number {
    try {
      const parsed = JSON.parse(content);
      const confidence = parseFloat(String(parsed.confidence ?? parsed.confidence_score ?? 0));
      return Math.max(0, Math.min(1, confidence));
    } catch {
      // Try regex extraction
      const match = content.match(/confidence[:\s]+(0\.\d+|1\.0|1)/i);
      if (match) return parseFloat(match[1]);
      return 0.5; // Default uncertainty
    }
  }

  private toStoredUnifiedConclusion(conclusion: ICLConclusion) {
    if (
      conclusion === "clear" ||
      conclusion === "needs_correction" ||
      conclusion === "reject" ||
      conclusion === "human_escalation"
    ) {
      return conclusion;
    }
    return "needs_correction";
  }

  /**
   * Get ICL cycles for a run.
   */
  async getCyclesForRun(runId: string): Promise<ICLResult[]> {
    const cycles = await sentinelStore.listIclCycles(runId);

    return cycles.map((c) => ({
      cycleId: c.cycleId,
      cycleNumber: c.cycleNumber,
      unifiedConclusion: (c.unifiedConclusion as ICLConclusion) ?? "uncertain",
      unifiedConfidence: c.unifiedConfidence ?? 0,
      opusConclusion: (c.opusInitialConclusion as ICLConclusion) ?? "uncertain",
      gptConclusion: (c.gptInitialConclusion as ICLConclusion) ?? "uncertain",
      debateRounds: (c.debateRounds as unknown as ICLRound[]) ?? [],
      completed: c.unifiedConclusion === "clear" && (c.unifiedConfidence ?? 0) >= 0.95,
      timestamp: c.createdAt as Date,
    }));
  }
}

// Singleton
let iclEngine: ICLEngine | null = null;

export function getICLEngine(): ICLEngine {
  if (!iclEngine) {
    iclEngine = new ICLEngine();
  }
  return iclEngine;
}
