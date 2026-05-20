/**
 * Sentinel Loop Audit Service
 * Append-only immutable audit trail with Merkle tree anchoring.
 * Every event is hashed and linked to its predecessor.
 */

import crypto from "crypto";
import { sentinelStore, type AuditLogRecord } from "./sentinel-store";

export interface AuditEntryPayload {
  eventType: string;
  phase: string;
  modelAttribution?: string;
  details: Record<string, unknown>;
}

export interface AuditEntry {
  entryId: string;
  runId: string;
  previousHash: string | null;
  currentHash: string;
  eventType: string;
  phase: string;
  modelAttribution: string | null;
  payload: Record<string, unknown>;
  timestamp: Date;
  checksum: string;
}

export class AuditService {
  /**
   * Create a SHA-256 hash of data
   */
  private sha256(data: string): string {
    return crypto.createHash("sha256").update(data).digest("hex");
  }

  private timestampToIso(timestamp: Date | string): string {
    return timestamp instanceof Date
      ? timestamp.toISOString()
      : new Date(timestamp).toISOString();
  }

  /**
   * Get the previous audit entry for a run to establish chain linkage
   */
  private async getPreviousEntry(runId: string): Promise<AuditEntry | null> {
    const entry = await sentinelStore.getLatestAuditEntry(runId);
    return entry ? this.toAuditEntry(entry) : null;
  }

  /**
   * Append an entry to the immutable audit chain.
   * Computes Merkle linkage: currentHash = sha256(previousHash + payload)
   */
  async appendEntry(
    runId: string,
    payload: AuditEntryPayload
  ): Promise<AuditEntry> {
    const entryId = this.generateEntryId();
    const timestamp = new Date();

    // Get previous hash for chain linkage
    const previous = await this.getPreviousEntry(runId);
    const previousHash = previous?.currentHash ?? null;

    // Build payload hash
    const payloadStr = JSON.stringify({
      entryId,
      runId,
      previousHash,
      eventType: payload.eventType,
      phase: payload.phase,
      modelAttribution: payload.modelAttribution ?? null,
      details: payload.details,
      timestamp: timestamp.toISOString(),
    });

    const currentHash = this.sha256(payloadStr);

    // Verify chain integrity
    const checksum = this.sha256(
      `${previousHash ?? "genesis"}:${currentHash}:${payloadStr}`
    );

    await sentinelStore.insertAuditEntry({
      entryId,
      runId,
      previousHash,
      currentHash,
      eventType: payload.eventType,
      phase: payload.phase,
      modelAttribution: payload.modelAttribution ?? null,
      payload: payload.details,
      timestamp,
      checksum,
    });

    // Update Merkle root on the pipeline run
    await this.updateMerkleRoot(runId);

    return {
      entryId,
      runId,
      previousHash,
      currentHash,
      eventType: payload.eventType,
      phase: payload.phase,
      modelAttribution: payload.modelAttribution ?? null,
      payload: payload.details,
      timestamp,
      checksum,
    };
  }

  /**
   * Verify the integrity of the audit chain for a run.
   * Returns true if all hashes verify correctly.
   */
  async verifyChain(runId: string): Promise<boolean> {
    const entries = await sentinelStore.getAuditEntries(runId);

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];

      // Check previous hash linkage
      if (i === 0) {
        // First entry should have null previousHash
        if (entry.previousHash !== null) return false;
      } else {
        const prevEntry = entries[i - 1];
        if (entry.previousHash !== prevEntry.currentHash) return false;
      }

      // Recompute checksum
      const payloadStr = JSON.stringify({
        entryId: entry.entryId,
        runId: entry.runId,
        previousHash: entry.previousHash,
        eventType: entry.eventType,
        phase: entry.phase,
        modelAttribution: entry.modelAttribution,
        details: entry.payload,
        timestamp: this.timestampToIso(entry.timestamp),
      });

      const expectedHash = this.sha256(payloadStr);
      if (entry.currentHash !== expectedHash) return false;

      const expectedChecksum = this.sha256(
        `${entry.previousHash ?? "genesis"}:${entry.currentHash}:${payloadStr}`
      );
      if (entry.checksum !== expectedChecksum) return false;
    }

    return true;
  }

  /**
   * Update the Merkle root on the pipeline run record.
   */
  private async updateMerkleRoot(runId: string): Promise<void> {
    const entries = await sentinelStore.getAuditEntries(runId);

    if (entries.length === 0) return;

    // Compute Merkle root from all entry hashes
    const hashes = entries.map((e) => e.currentHash);
    const merkleRoot = this.computeMerkleRoot(hashes);

    await sentinelStore.updatePipelineRun(runId, { merkleRoot });
  }

  /**
   * Compute Merkle root from an array of hashes.
   */
  private computeMerkleRoot(hashes: string[]): string {
    if (hashes.length === 0) return this.sha256("empty");
    if (hashes.length === 1) return hashes[0];

    let level = [...hashes];
    while (level.length > 1) {
      const nextLevel: string[] = [];
      for (let i = 0; i < level.length; i += 2) {
        const left = level[i];
        const right = level[i + 1] ?? left; // Duplicate last if odd
        nextLevel.push(this.sha256(`${left}:${right}`));
      }
      level = nextLevel;
    }
    return level[0];
  }

  /**
   * Get the full audit trail for a run.
   */
  async getTrail(runId: string): Promise<AuditEntry[]> {
    const entries = await sentinelStore.getAuditEntries(runId);
    return entries.map((e) => ({
      entryId: e.entryId,
      runId: e.runId,
      previousHash: e.previousHash,
      currentHash: e.currentHash,
      eventType: e.eventType,
      phase: e.phase,
      modelAttribution: e.modelAttribution,
      payload: (e.payload ?? {}) as Record<string, unknown>,
      timestamp: e.timestamp instanceof Date ? e.timestamp : new Date(e.timestamp),
      checksum: e.checksum,
    }));
  }

  /**
   * Get the Merkle root for a run.
   */
  async getMerkleRoot(runId: string): Promise<string | null> {
    const run = await sentinelStore.getRun(runId);
    return run?.merkleRoot ?? null;
  }

  private generateEntryId(): string {
    return `audit_${crypto.randomUUID()}`;
  }

  private toAuditEntry(entry: AuditLogRecord): AuditEntry {
    return {
      entryId: entry.entryId,
      runId: entry.runId,
      previousHash: entry.previousHash,
      currentHash: entry.currentHash,
      eventType: entry.eventType,
      phase: entry.phase,
      modelAttribution: entry.modelAttribution,
      payload: (entry.payload ?? {}) as Record<string, unknown>,
      timestamp:
        entry.timestamp instanceof Date ? entry.timestamp : new Date(entry.timestamp),
      checksum: entry.checksum,
    };
  }
}

// Singleton
let auditService: AuditService | null = null;

export function getAuditService(): AuditService {
  if (!auditService) {
    auditService = new AuditService();
  }
  return auditService;
}
