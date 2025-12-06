/**
 * Adapter interfaces and implementations
 */

// Interfaces
export type {
  StorageAdapter,
  StoredIdentity,
  StoredProject,
  StoredEnvironment,
  StoredSecret,
  StoredDeviceToken,
  StoredTeamMember,
} from './storage.js';

export type { AuthAdapter, MockAuthAdapterOptions } from './auth.js';

export type { AuditAdapter } from './audit.js';

// Implementations
export { createMemoryStorageAdapter } from './memory.js';
export { createMockAuthAdapter } from './auth.js';
export { createMemoryAuditAdapter } from './audit.js';
