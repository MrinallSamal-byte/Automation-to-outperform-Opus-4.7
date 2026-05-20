import { and, asc, desc, eq } from "drizzle-orm";
import {
  auditLog,
  iclCycles,
  modelConfigs,
  pipelineRuns,
  proposedPatches,
  reconnaissanceReports,
  sandboxExecutions,
  threatAnalysisReports,
  users,
  verificationGates,
  vulnerabilityCandidates,
} from "@db/schema";
import { env } from "../lib/env";
import { getDb } from "../queries/connection";
import {
  DEFAULT_MODEL_CONFIGS,
  type ModelTier,
} from "./default-model-configs";

export type PipelineRunRecord = typeof pipelineRuns.$inferSelect;
export type PipelineRunInsert = typeof pipelineRuns.$inferInsert;
export type ReconnaissanceReportRecord =
  typeof reconnaissanceReports.$inferSelect;
export type ReconnaissanceReportInsert =
  typeof reconnaissanceReports.$inferInsert;
export type VulnerabilityCandidateRecord =
  typeof vulnerabilityCandidates.$inferSelect;
export type VulnerabilityCandidateInsert =
  typeof vulnerabilityCandidates.$inferInsert;
export type ThreatAnalysisReportRecord =
  typeof threatAnalysisReports.$inferSelect;
export type ThreatAnalysisReportInsert =
  typeof threatAnalysisReports.$inferInsert;
export type ProposedPatchRecord = typeof proposedPatches.$inferSelect;
export type ProposedPatchInsert = typeof proposedPatches.$inferInsert;
export type IclCycleRecord = typeof iclCycles.$inferSelect;
export type IclCycleInsert = typeof iclCycles.$inferInsert;
export type VerificationGateRecord = typeof verificationGates.$inferSelect;
export type VerificationGateInsert = typeof verificationGates.$inferInsert;
export type AuditLogRecord = typeof auditLog.$inferSelect;
export type AuditLogInsert = typeof auditLog.$inferInsert;
export type SandboxExecutionRecord = typeof sandboxExecutions.$inferSelect;
export type SandboxExecutionInsert = typeof sandboxExecutions.$inferInsert;
export type ModelConfigRecord = typeof modelConfigs.$inferSelect;
export type ModelConfigInsert = typeof modelConfigs.$inferInsert;
export type UserRecord = typeof users.$inferSelect;
export type UserInsert = typeof users.$inferInsert;

function hasDatabase() {
  return env.databaseUrl.trim().length > 0;
}

function asDate(value: Date | string | null | undefined) {
  if (value instanceof Date) return value;
  if (typeof value === "string") return new Date(value);
  return new Date();
}

function compareDates(a: Date | string, b: Date | string) {
  return asDate(a).getTime() - asDate(b).getTime();
}

function nextId(rows: Array<{ id: number }>) {
  return rows.length === 0 ? 1 : Math.max(...rows.map((row) => row.id)) + 1;
}

function defaultModelRows(): ModelConfigRecord[] {
  const now = new Date();
  return DEFAULT_MODEL_CONFIGS.map((config, index) => ({
    id: index + 1,
    configKey: config.configKey,
    modelName: config.modelName,
    tier: config.tier,
    priority: config.priority,
    timeout: config.timeout,
    maxRetries: config.maxRetries,
    contextWindow: config.contextWindow,
    temperature: config.temperature,
    isActive: config.isActive,
    createdAt: now,
    updatedAt: now,
  }));
}

const memory = {
  users: [] as UserRecord[],
  pipelineRuns: [] as PipelineRunRecord[],
  reconnaissanceReports: [] as ReconnaissanceReportRecord[],
  vulnerabilityCandidates: [] as VulnerabilityCandidateRecord[],
  threatAnalysisReports: [] as ThreatAnalysisReportRecord[],
  proposedPatches: [] as ProposedPatchRecord[],
  iclCycles: [] as IclCycleRecord[],
  verificationGates: [] as VerificationGateRecord[],
  auditLog: [] as AuditLogRecord[],
  sandboxExecutions: [] as SandboxExecutionRecord[],
  modelConfigs: defaultModelRows(),
};

function sortByPriority<T extends { priority: number }>(rows: T[]) {
  return [...rows].sort((a, b) => a.priority - b.priority);
}

function makePipelineRun(values: PipelineRunInsert): PipelineRunRecord {
  const now = new Date();
  return {
    id: nextId(memory.pipelineRuns),
    runId: values.runId,
    repositoryUrl: values.repositoryUrl,
    repositoryFingerprint: values.repositoryFingerprint,
    currentPhase: values.currentPhase ?? "reconnaissance",
    haltReason: values.haltReason ?? null,
    merkleRoot: values.merkleRoot ?? null,
    allIclCyclesClear: values.allIclCyclesClear ?? false,
    allGatesPassed: values.allGatesPassed ?? false,
    humanEscalationRequired: values.humanEscalationRequired ?? false,
    finalPatchChecksum: values.finalPatchChecksum ?? null,
    createdAt: values.createdAt ?? now,
    updatedAt: values.updatedAt ?? now,
  };
}

function makeReconnaissanceReport(
  values: ReconnaissanceReportInsert,
): ReconnaissanceReportRecord {
  return {
    id: nextId(memory.reconnaissanceReports),
    reportId: values.reportId,
    runId: values.runId,
    previousChecksum: values.previousChecksum ?? null,
    repositoryFingerprint: values.repositoryFingerprint,
    totalFilesRequired: values.totalFilesRequired,
    totalFilesIngested: values.totalFilesIngested,
    missingFiles: values.missingFiles ?? null,
    crossReferenceCoverage: values.crossReferenceCoverage,
    contextCompletenessScore: values.contextCompletenessScore,
    codeContext: values.codeContext ?? null,
    reasoningTraceUri: values.reasoningTraceUri ?? null,
    modelAttribution: values.modelAttribution ?? null,
    checksum: values.checksum,
    createdAt: values.createdAt ?? new Date(),
  };
}

function makeVulnerabilityCandidate(
  values: VulnerabilityCandidateInsert,
): VulnerabilityCandidateRecord {
  return {
    id: nextId(memory.vulnerabilityCandidates),
    candidateId: values.candidateId,
    reportId: values.reportId,
    runId: values.runId,
    cweId: values.cweId ?? null,
    cveReferences: values.cveReferences ?? null,
    severity: values.severity,
    confidence: values.confidence,
    filePath: values.filePath,
    lineStart: values.lineStart,
    lineEnd: values.lineEnd,
    columnStart: values.columnStart ?? null,
    columnEnd: values.columnEnd ?? null,
    functionName: values.functionName ?? null,
    className: values.className ?? null,
    evidenceChain: values.evidenceChain ?? null,
    description: values.description,
    modelAttribution: values.modelAttribution,
    contextCompletenessScore: values.contextCompletenessScore,
    crossReferenceCoverage: values.crossReferenceCoverage,
    fullContextIncluded: values.fullContextIncluded ?? true,
    disputes: values.disputes ?? null,
    createdAt: values.createdAt ?? new Date(),
  };
}

function makeThreatAnalysisReport(
  values: ThreatAnalysisReportInsert,
): ThreatAnalysisReportRecord {
  return {
    id: nextId(memory.threatAnalysisReports),
    reportId: values.reportId,
    runId: values.runId,
    previousChecksum: values.previousChecksum,
    repositoryFingerprint: values.repositoryFingerprint,
    validatedThreats: values.validatedThreats ?? null,
    fixStrategies: values.fixStrategies ?? null,
    attackTrees: values.attackTrees ?? null,
    impactScores: values.impactScores ?? null,
    reasoningTraceUri: values.reasoningTraceUri ?? null,
    modelAttribution: values.modelAttribution ?? null,
    checksum: values.checksum,
    createdAt: values.createdAt ?? new Date(),
  };
}

function makeProposedPatch(values: ProposedPatchInsert): ProposedPatchRecord {
  return {
    id: nextId(memory.proposedPatches),
    patchId: values.patchId,
    runId: values.runId,
    previousChecksum: values.previousChecksum,
    targetStrategyId: values.targetStrategyId,
    hunks: values.hunks ?? null,
    patchSafetyReport: values.patchSafetyReport ?? null,
    gate1Status: values.gate1Status ?? "pending",
    gate1Verifier: values.gate1Verifier ?? "deepseek-4r-pro",
    patchChecksum: values.patchChecksum,
    reasoningTraceUri: values.reasoningTraceUri ?? null,
    checksum: values.checksum,
    createdAt: values.createdAt ?? new Date(),
  };
}

function makeIclCycle(values: IclCycleInsert): IclCycleRecord {
  return {
    id: nextId(memory.iclCycles),
    cycleId: values.cycleId,
    runId: values.runId,
    cycleNumber: values.cycleNumber,
    auditors: values.auditors ?? null,
    mode: values.mode ?? "independent",
    opusInitialConclusion: values.opusInitialConclusion ?? null,
    gptInitialConclusion: values.gptInitialConclusion ?? null,
    debateRounds: values.debateRounds ?? null,
    unifiedConclusion: values.unifiedConclusion ?? null,
    unifiedConfidence: values.unifiedConfidence ?? null,
    debateTranscriptUri: values.debateTranscriptUri ?? null,
    checksumOfAuditedDiff: values.checksumOfAuditedDiff,
    completedAt: values.completedAt ?? null,
    createdAt: values.createdAt ?? new Date(),
  };
}

function makeVerificationGate(
  values: VerificationGateInsert,
): VerificationGateRecord {
  return {
    id: nextId(memory.verificationGates),
    gateId: values.gateId,
    runId: values.runId,
    status: values.status ?? "pending",
    verifier: values.verifier,
    reportUri: values.reportUri ?? null,
    checksum: values.checksum,
    completedAt: values.completedAt ?? null,
    createdAt: values.createdAt ?? new Date(),
  };
}

function makeAuditLog(values: AuditLogInsert): AuditLogRecord {
  return {
    id: nextId(memory.auditLog),
    entryId: values.entryId,
    runId: values.runId,
    previousHash: values.previousHash ?? null,
    currentHash: values.currentHash,
    eventType: values.eventType,
    phase: values.phase,
    modelAttribution: values.modelAttribution ?? null,
    payload: values.payload ?? null,
    timestamp: values.timestamp ?? new Date(),
    checksum: values.checksum,
  };
}

function makeSandboxExecution(
  values: SandboxExecutionInsert,
): SandboxExecutionRecord {
  return {
    id: nextId(memory.sandboxExecutions),
    executionId: values.executionId,
    runId: values.runId,
    vmType: values.vmType ?? "firecracker",
    patchApplied: values.patchApplied ?? false,
    buildSuccess: values.buildSuccess ?? false,
    buildWarnings: values.buildWarnings ?? 0,
    testSuitePassed: values.testSuitePassed ?? false,
    testsPassed: values.testsPassed ?? 0,
    testsTotal: values.testsTotal ?? 0,
    securityTestsPassed: values.securityTestsPassed ?? false,
    fuzzingTestsPassed: values.fuzzingTestsPassed ?? false,
    fuzzingInputsTested: values.fuzzingInputsTested ?? 0,
    behavioralDeviationDetected: values.behavioralDeviationDetected ?? false,
    executionLog: values.executionLog ?? null,
    executionReport: values.executionReport ?? null,
    startedAt: values.startedAt ?? new Date(),
    completedAt: values.completedAt ?? null,
  };
}

function makeUser(values: UserInsert): UserRecord {
  const now = new Date();
  return {
    id: nextId(memory.users),
    unionId: values.unionId,
    name: values.name ?? null,
    email: values.email ?? null,
    avatar: values.avatar ?? null,
    role: values.role ?? "user",
    createdAt: values.createdAt ?? now,
    updatedAt: values.updatedAt ?? now,
    lastSignInAt: values.lastSignInAt ?? now,
  };
}

export const sentinelStore = {
  isMemoryMode() {
    return !hasDatabase();
  },

  async insertPipelineRun(values: PipelineRunInsert) {
    if (hasDatabase()) {
      await getDb().insert(pipelineRuns).values(values);
      return;
    }
    memory.pipelineRuns.push(makePipelineRun(values));
  },

  async listRuns(limit: number, offset: number) {
    if (hasDatabase()) {
      const db = getDb();
      const rows = await db
        .select()
        .from(pipelineRuns)
        .orderBy(desc(pipelineRuns.createdAt))
        .limit(limit)
        .offset(offset);
      const total = await db.select({ id: pipelineRuns.id }).from(pipelineRuns);
      return { runs: rows, total: total.length };
    }

    const rows = [...memory.pipelineRuns].sort((a, b) =>
      compareDates(b.createdAt, a.createdAt),
    );
    return { runs: rows.slice(offset, offset + limit), total: rows.length };
  },

  async getRun(runId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(pipelineRuns)
        .where(eq(pipelineRuns.runId, runId))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return memory.pipelineRuns.find((run) => run.runId === runId) ?? null;
  },

  async updatePipelineRun(runId: string, set: Partial<PipelineRunInsert>) {
    if (hasDatabase()) {
      await getDb()
        .update(pipelineRuns)
        .set(set)
        .where(eq(pipelineRuns.runId, runId));
      return;
    }
    const row = memory.pipelineRuns.find((run) => run.runId === runId);
    if (row) Object.assign(row, set);
  },

  async insertReconnaissanceReport(values: ReconnaissanceReportInsert) {
    if (hasDatabase()) {
      await getDb().insert(reconnaissanceReports).values(values);
      return;
    }
    memory.reconnaissanceReports.push(makeReconnaissanceReport(values));
  },

  async getReconnaissanceReport(runId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(reconnaissanceReports)
        .where(eq(reconnaissanceReports.runId, runId))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return (
      memory.reconnaissanceReports.find((report) => report.runId === runId) ??
      null
    );
  },

  async insertVulnerabilityCandidate(values: VulnerabilityCandidateInsert) {
    if (hasDatabase()) {
      await getDb().insert(vulnerabilityCandidates).values(values);
      return;
    }
    memory.vulnerabilityCandidates.push(makeVulnerabilityCandidate(values));
  },

  async listCandidates(
    runId: string,
    severity?: VulnerabilityCandidateRecord["severity"],
  ) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(vulnerabilityCandidates)
        .where(eq(vulnerabilityCandidates.runId, runId));
      return severity ? rows.filter((row) => row.severity === severity) : rows;
    }
    const rows = memory.vulnerabilityCandidates.filter(
      (candidate) => candidate.runId === runId,
    );
    return severity ? rows.filter((row) => row.severity === severity) : rows;
  },

  async getCandidate(candidateId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(vulnerabilityCandidates)
        .where(eq(vulnerabilityCandidates.candidateId, candidateId))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return (
      memory.vulnerabilityCandidates.find(
        (candidate) => candidate.candidateId === candidateId,
      ) ?? null
    );
  },

  async insertThreatAnalysisReport(values: ThreatAnalysisReportInsert) {
    if (hasDatabase()) {
      await getDb().insert(threatAnalysisReports).values(values);
      return;
    }
    memory.threatAnalysisReports.push(makeThreatAnalysisReport(values));
  },

  async getThreatAnalysisReport(runId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(threatAnalysisReports)
        .where(eq(threatAnalysisReports.runId, runId))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return (
      memory.threatAnalysisReports.find((report) => report.runId === runId) ??
      null
    );
  },

  async insertProposedPatch(values: ProposedPatchInsert) {
    if (hasDatabase()) {
      await getDb().insert(proposedPatches).values(values);
      return;
    }
    memory.proposedPatches.push(makeProposedPatch(values));
  },

  async getProposedPatch(runId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(proposedPatches)
        .where(eq(proposedPatches.runId, runId))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return memory.proposedPatches.find((patch) => patch.runId === runId) ?? null;
  },

  async updateProposedPatchByPatchId(
    patchId: string,
    set: Partial<ProposedPatchInsert>,
  ) {
    if (hasDatabase()) {
      await getDb()
        .update(proposedPatches)
        .set(set)
        .where(eq(proposedPatches.patchId, patchId));
      return;
    }
    const patch = memory.proposedPatches.find((row) => row.patchId === patchId);
    if (patch) Object.assign(patch, set);
  },

  async insertIclCycle(values: IclCycleInsert) {
    if (hasDatabase()) {
      await getDb().insert(iclCycles).values(values);
      return;
    }
    memory.iclCycles.push(makeIclCycle(values));
  },

  async listIclCycles(runId: string) {
    if (hasDatabase()) {
      return getDb()
        .select()
        .from(iclCycles)
        .where(eq(iclCycles.runId, runId))
        .orderBy(asc(iclCycles.cycleNumber));
    }
    return [...memory.iclCycles]
      .filter((cycle) => cycle.runId === runId)
      .sort((a, b) => a.cycleNumber - b.cycleNumber);
  },

  async insertVerificationGate(values: VerificationGateInsert) {
    if (hasDatabase()) {
      await getDb().insert(verificationGates).values(values);
      return;
    }
    memory.verificationGates.push(makeVerificationGate(values));
  },

  async listVerificationGates(runId: string) {
    if (hasDatabase()) {
      return getDb()
        .select()
        .from(verificationGates)
        .where(eq(verificationGates.runId, runId))
        .orderBy(asc(verificationGates.createdAt));
    }
    return [...memory.verificationGates]
      .filter((gate) => gate.runId === runId)
      .sort((a, b) => compareDates(a.createdAt, b.createdAt));
  },

  async insertAuditEntry(values: AuditLogInsert) {
    if (hasDatabase()) {
      await getDb().insert(auditLog).values(values);
      return;
    }
    memory.auditLog.push(makeAuditLog(values));
  },

  async getAuditEntries(runId: string) {
    if (hasDatabase()) {
      return getDb()
        .select()
        .from(auditLog)
        .where(eq(auditLog.runId, runId))
        .orderBy(asc(auditLog.timestamp), asc(auditLog.id));
    }
    return [...memory.auditLog]
      .filter((entry) => entry.runId === runId)
      .sort((a, b) => compareDates(a.timestamp, b.timestamp) || a.id - b.id);
  },

  async getLatestAuditEntry(runId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(auditLog)
        .where(eq(auditLog.runId, runId))
        .orderBy(desc(auditLog.timestamp), desc(auditLog.id))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return (
      [...memory.auditLog]
        .filter((entry) => entry.runId === runId)
        .sort((a, b) => compareDates(b.timestamp, a.timestamp) || b.id - a.id)
        .at(0) ?? null
    );
  },

  async insertSandboxExecution(values: SandboxExecutionInsert) {
    if (hasDatabase()) {
      await getDb().insert(sandboxExecutions).values(values);
      return;
    }
    memory.sandboxExecutions.push(makeSandboxExecution(values));
  },

  async updateSandboxExecution(
    executionId: string,
    set: Partial<SandboxExecutionInsert>,
  ) {
    if (hasDatabase()) {
      await getDb()
        .update(sandboxExecutions)
        .set(set)
        .where(eq(sandboxExecutions.executionId, executionId));
      return;
    }
    const execution = memory.sandboxExecutions.find(
      (row) => row.executionId === executionId,
    );
    if (execution) Object.assign(execution, set);
  },

  async listSandboxExecutions(runId: string) {
    if (hasDatabase()) {
      return getDb()
        .select()
        .from(sandboxExecutions)
        .where(eq(sandboxExecutions.runId, runId));
    }
    return memory.sandboxExecutions.filter(
      (execution) => execution.runId === runId,
    );
  },

  async ensureDefaultModelConfigs() {
    if (hasDatabase()) {
      const db = getDb();
      for (const config of DEFAULT_MODEL_CONFIGS) {
        await db
          .insert(modelConfigs)
          .values(config)
          .onDuplicateKeyUpdate({
            set: {
              modelName: config.modelName,
              tier: config.tier,
              priority: config.priority,
              timeout: config.timeout,
              maxRetries: config.maxRetries,
              contextWindow: config.contextWindow,
              temperature: config.temperature,
            },
          });
      }
      return;
    }

    for (const config of DEFAULT_MODEL_CONFIGS) {
      const existing = memory.modelConfigs.find(
        (row) => row.configKey === config.configKey,
      );
      if (!existing) {
        memory.modelConfigs.push({
          ...config,
          id: nextId(memory.modelConfigs),
          createdAt: new Date(),
          updatedAt: new Date(),
        });
      }
    }
  },

  async listModelConfigs() {
    await this.ensureDefaultModelConfigs();
    if (hasDatabase()) {
      return getDb().select().from(modelConfigs).orderBy(asc(modelConfigs.tier));
    }
    return sortByPriority(memory.modelConfigs).sort((a, b) =>
      a.tier.localeCompare(b.tier),
    );
  },

  async listActiveModelConfigsByTier(tier: ModelTier) {
    await this.ensureDefaultModelConfigs();
    if (hasDatabase()) {
      return getDb()
        .select()
        .from(modelConfigs)
        .where(and(eq(modelConfigs.tier, tier), eq(modelConfigs.isActive, true)))
        .orderBy(asc(modelConfigs.priority));
    }
    return sortByPriority(
      memory.modelConfigs.filter(
        (config) => config.tier === tier && config.isActive !== false,
      ),
    );
  },

  async getModelConfigByKey(configKey: string) {
    await this.ensureDefaultModelConfigs();
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(modelConfigs)
        .where(eq(modelConfigs.configKey, configKey))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return (
      memory.modelConfigs.find((config) => config.configKey === configKey) ??
      null
    );
  },

  async updateModelConfig(
    configKey: string,
    set: Partial<Pick<ModelConfigInsert, "isActive" | "priority">>,
  ) {
    if (hasDatabase()) {
      await getDb()
        .update(modelConfigs)
        .set({ ...set, updatedAt: new Date() })
        .where(eq(modelConfigs.configKey, configKey));
      return;
    }
    const config = memory.modelConfigs.find(
      (row) => row.configKey === configKey,
    );
    if (config) Object.assign(config, set, { updatedAt: new Date() });
  },

  async findUserByUnionId(unionId: string) {
    if (hasDatabase()) {
      const rows = await getDb()
        .select()
        .from(users)
        .where(eq(users.unionId, unionId))
        .limit(1);
      return rows.at(0) ?? null;
    }
    return memory.users.find((user) => user.unionId === unionId) ?? null;
  },

  async upsertUser(data: UserInsert) {
    if (hasDatabase()) {
      await getDb()
        .insert(users)
        .values(data)
        .onDuplicateKeyUpdate({ set: data });
      return;
    }

    const existing = memory.users.find((user) => user.unionId === data.unionId);
    if (existing) {
      Object.assign(existing, data, { updatedAt: new Date() });
      return;
    }
    memory.users.push(makeUser(data));
  },
};
