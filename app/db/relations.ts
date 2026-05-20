import { relations } from "drizzle-orm";
import {
  pipelineRuns,
  reconnaissanceReports,
  vulnerabilityCandidates,
  threatAnalysisReports,
  proposedPatches,
  iclCycles,
  verificationGates,
  auditLog,
  sandboxExecutions,
} from "./schema";

export const pipelineRunRelations = relations(pipelineRuns, ({ many }) => ({
  reconnaissanceReports: many(reconnaissanceReports),
  vulnerabilityCandidates: many(vulnerabilityCandidates),
  threatAnalysisReports: many(threatAnalysisReports),
  proposedPatches: many(proposedPatches),
  iclCycles: many(iclCycles),
  verificationGates: many(verificationGates),
  auditLogs: many(auditLog),
  sandboxExecutions: many(sandboxExecutions),
}));

export const reconnaissanceReportRelations = relations(reconnaissanceReports, ({ one, many }) => ({
  run: one(pipelineRuns, { fields: [reconnaissanceReports.runId], references: [pipelineRuns.runId] }),
  candidates: many(vulnerabilityCandidates),
}));

export const vulnerabilityCandidateRelations = relations(vulnerabilityCandidates, ({ one }) => ({
  report: one(reconnaissanceReports, { fields: [vulnerabilityCandidates.reportId], references: [reconnaissanceReports.reportId] }),
  run: one(pipelineRuns, { fields: [vulnerabilityCandidates.runId], references: [pipelineRuns.runId] }),
}));

export const threatAnalysisReportRelations = relations(threatAnalysisReports, ({ one }) => ({
  run: one(pipelineRuns, { fields: [threatAnalysisReports.runId], references: [pipelineRuns.runId] }),
}));

export const proposedPatchRelations = relations(proposedPatches, ({ one }) => ({
  run: one(pipelineRuns, { fields: [proposedPatches.runId], references: [pipelineRuns.runId] }),
}));

export const iclCycleRelations = relations(iclCycles, ({ one }) => ({
  run: one(pipelineRuns, { fields: [iclCycles.runId], references: [pipelineRuns.runId] }),
}));

export const verificationGateRelations = relations(verificationGates, ({ one }) => ({
  run: one(pipelineRuns, { fields: [verificationGates.runId], references: [pipelineRuns.runId] }),
}));

export const auditLogRelations = relations(auditLog, ({ one }) => ({
  run: one(pipelineRuns, { fields: [auditLog.runId], references: [pipelineRuns.runId] }),
}));

export const sandboxExecutionRelations = relations(sandboxExecutions, ({ one }) => ({
  run: one(pipelineRuns, { fields: [sandboxExecutions.runId], references: [pipelineRuns.runId] }),
}));
