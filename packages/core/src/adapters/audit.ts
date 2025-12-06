/**
 * Audit Adapter Interface
 *
 * Optional adapter for audit logging.
 * Implement for compliance requirements (SOC2, HIPAA, etc.)
 */

import type { AuditEntry, AuditFilter } from '../types.js';

export interface AuditAdapter {
  /**
   * Log an audit entry
   */
  log(entry: Omit<AuditEntry, 'id'>): Promise<void>;

  /**
   * Query audit log with filters
   */
  query(filter: AuditFilter): Promise<AuditEntry[]>;

  /**
   * Get a single audit entry by ID
   */
  get?(id: string): Promise<AuditEntry | null>;

  /**
   * Delete old audit entries (for retention policies)
   */
  prune?(olderThan: Date): Promise<number>;
}

// ============================================================================
// In-Memory Audit Adapter (for testing)
// ============================================================================

export function createMemoryAuditAdapter(): AuditAdapter {
  const entries: AuditEntry[] = [];

  return {
    async log(entry): Promise<void> {
      entries.push({
        ...entry,
        id: `audit_${Date.now()}_${Math.random().toString(36).slice(2)}`,
      });
    },

    async query(filter): Promise<AuditEntry[]> {
      let results = [...entries];

      if (filter.userId) {
        results = results.filter((e) => e.userId === filter.userId);
      }
      if (filter.action) {
        results = results.filter((e) => e.action === filter.action);
      }
      if (filter.resource) {
        results = results.filter((e) => e.resource === filter.resource);
      }
      if (filter.since) {
        results = results.filter((e) => e.timestamp >= filter.since!);
      }
      if (filter.until) {
        results = results.filter((e) => e.timestamp <= filter.until!);
      }

      // Sort by timestamp descending (newest first)
      results.sort((a, b) => b.timestamp.getTime() - a.timestamp.getTime());

      if (filter.offset) {
        results = results.slice(filter.offset);
      }
      if (filter.limit) {
        results = results.slice(0, filter.limit);
      }

      return results;
    },

    async get(id): Promise<AuditEntry | null> {
      return entries.find((e) => e.id === id) ?? null;
    },

    async prune(olderThan): Promise<number> {
      const before = entries.length;
      const cutoff = olderThan.getTime();
      const remaining = entries.filter((e) => e.timestamp.getTime() >= cutoff);
      entries.length = 0;
      entries.push(...remaining);
      return before - entries.length;
    },
  };
}
