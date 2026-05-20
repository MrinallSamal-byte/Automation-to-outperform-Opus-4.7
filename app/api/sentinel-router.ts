/**
 * Sentinel Loop tRPC Router
 * Exposes all pipeline management APIs to the frontend.
 */

import { z } from "zod";
import { createRouter, authedQuery } from "./middleware";
import { getWorkflowEngine } from "./services/workflow-engine";
import { getModelGateway } from "./services/model-gateway";
import { getAuditService } from "./services/audit-service";
import { getICLEngine } from "./services/icl-engine";
import { getGateService } from "./services/gate-service";
import { sentinelStore } from "./services/sentinel-store";

const engine = getWorkflowEngine();
const gateway = getModelGateway();
const auditService = getAuditService();
const iclEngine = getICLEngine();
const gateService = getGateService();

export const sentinelRouter = createRouter({
  // ─── Pipeline Management ──────────────────────────────────────────────────

  startPipeline: authedQuery
    .input(
      z.object({
        repositoryUrl: z.string().url(),
        branch: z.string().optional(),
        autoCommit: z.boolean().optional(),
      })
    )
    .mutation(async ({ input }) => {
      const result = await engine.startPipeline({
        repositoryUrl: input.repositoryUrl,
        branch: input.branch,
        autoCommit: input.autoCommit,
      });
      return result;
    }),

  getStatus: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return engine.getStatus(input.runId);
    }),

  listRuns: authedQuery
    .input(
      z.object({
        limit: z.number().min(1).max(100).default(20),
        offset: z.number().min(0).default(0),
      })
    )
    .query(async ({ input }) => {
      return sentinelStore.listRuns(input.limit, input.offset);
    }),

  getRun: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      const run = await sentinelStore.getRun(input.runId);
      if (!run) throw new Error("Run not found");
      return run;
    }),

  // ─── Vulnerability Candidates ─────────────────────────────────────────────

  listCandidates: authedQuery
    .input(
      z.object({
        runId: z.string(),
        severity: z
          .enum(["critical", "high", "medium", "low", "info"])
          .optional(),
      })
    )
    .query(async ({ input }) => {
      return sentinelStore.listCandidates(input.runId, input.severity);
    }),

  getCandidate: authedQuery
    .input(z.object({ candidateId: z.string() }))
    .query(async ({ input }) => {
      const candidate = await sentinelStore.getCandidate(input.candidateId);
      if (!candidate) throw new Error("Candidate not found");
      return candidate;
    }),

  // ─── Reports ──────────────────────────────────────────────────────────────

  getReconnaissanceReport: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return sentinelStore.getReconnaissanceReport(input.runId);
    }),

  getThreatAnalysisReport: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return sentinelStore.getThreatAnalysisReport(input.runId);
    }),

  getProposedPatch: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return sentinelStore.getProposedPatch(input.runId);
    }),

  // ─── ICL Cycles ───────────────────────────────────────────────────────────

  listIclCycles: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return iclEngine.getCyclesForRun(input.runId);
    }),

  // ─── Verification Gates ───────────────────────────────────────────────────

  listGates: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return gateService.getGatesForRun(input.runId);
    }),

  // ─── Audit Trail ──────────────────────────────────────────────────────────

  getAuditTrail: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return auditService.getTrail(input.runId);
    }),

  verifyAuditChain: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      const valid = await auditService.verifyChain(input.runId);
      const merkleRoot = await auditService.getMerkleRoot(input.runId);
      return { valid, merkleRoot };
    }),

  // ─── Sandbox ──────────────────────────────────────────────────────────────

  getSandboxExecutions: authedQuery
    .input(z.object({ runId: z.string() }))
    .query(async ({ input }) => {
      return sentinelStore.listSandboxExecutions(input.runId);
    }),

  // ─── Model Configurations ─────────────────────────────────────────────────

  listModelConfigs: authedQuery.query(async () => {
    return sentinelStore.listModelConfigs();
  }),

  updateModelConfig: authedQuery
    .input(
      z.object({
        configKey: z.string(),
        isActive: z.boolean().optional(),
        priority: z.number().min(1).max(10).optional(),
      })
    )
    .mutation(async ({ input }) => {
      await sentinelStore.updateModelConfig(input.configKey, {
        ...(input.isActive !== undefined && { isActive: input.isActive }),
        ...(input.priority !== undefined && { priority: input.priority }),
      });

      return { success: true };
    }),

  refreshModelChains: authedQuery.mutation(async () => {
    await gateway.refreshChains();
    return { success: true };
  }),

  // ─── Dashboard Statistics ─────────────────────────────────────────────────

  getDashboardStats: authedQuery.query(async () => {
    const { runs } = await sentinelStore.listRuns(1000, 0);
    const candidates = (
      await Promise.all(
        runs.map((run) => sentinelStore.listCandidates(run.runId)),
      )
    ).flat();
    const audits = (
      await Promise.all(
        runs.map((run) => sentinelStore.getAuditEntries(run.runId)),
      )
    ).flat();

    const totalRuns = runs.length;
    const completedRuns = runs.filter(
      (r) => r.currentPhase === "commit"
    ).length;
    const haltedRuns = runs.filter(
      (r) => r.currentPhase === "halted" || r.currentPhase === "human_escalation"
    ).length;
    const inProgressRuns = totalRuns - completedRuns - haltedRuns;

    const criticalVulns = candidates.filter(
      (c) => c.severity === "critical"
    ).length;
    const highVulns = candidates.filter((c) => c.severity === "high").length;

    const phaseDistribution = runs.reduce(
      (acc, r) => {
        acc[r.currentPhase] = (acc[r.currentPhase] || 0) + 1;
        return acc;
      },
      {} as Record<string, number>
    );

    return {
      totalRuns,
      completedRuns,
      haltedRuns,
      inProgressRuns,
      totalVulnerabilities: candidates.length,
      criticalVulns,
      highVulns,
      totalAuditEntries: audits.length,
      phaseDistribution,
    };
  }),
});
