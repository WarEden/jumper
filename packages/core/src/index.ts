/**
 * @jumper/core
 *
 * Core library for Jumper secrets management.
 * Backend-agnostic - use adapters to connect to different storage/auth systems.
 *
 * @example
 * ```typescript
 * import { Jumper, createMemoryStorageAdapter, createMockAuthAdapter } from '@jumper/core';
 *
 * const jumper = new Jumper({
 *   storage: createMemoryStorageAdapter(),
 *   auth: createMockAuthAdapter(),
 *   serverSecret: process.env.JUMPER_SERVER_SECRET!,
 * });
 *
 * // Start session after OAuth
 * await jumper.startSession(userId, 'github', oauthSub);
 *
 * // Use secrets
 * await jumper.setSecret('my-project', 'development', 'DATABASE_URL', 'postgres://...');
 * const dbUrl = await jumper.getSecret('my-project', 'development', 'DATABASE_URL');
 * ```
 */

// Main class
export { Jumper, createTestJumper } from './jumper.js';
export type { JumperConfig, JumperSession } from './jumper.js';

// Types
export type {
  EncryptedData,
  Keypair,
  Identity,
  OAuthProviderInfo,
  RecoveryStatus,
  Project,
  Environment,
  SecretMetadata,
  Secret,
  DeviceToken,
  AuthUser,
  OAuthResult,
  SessionToken,
  AuditAction,
  AuditResource,
  AuditEntry,
  AuditFilter,
} from './types.js';

// Adapters
export type {
  StorageAdapter,
  StoredIdentity,
  StoredProject,
  StoredEnvironment,
  StoredSecret,
  StoredDeviceToken,
  StoredTeamMember,
} from './adapters/storage.js';

export type { AuthAdapter, MockAuthAdapterOptions } from './adapters/auth.js';

export type { AuditAdapter } from './adapters/audit.js';

export { createMemoryStorageAdapter } from './adapters/memory.js';
export { createMockAuthAdapter } from './adapters/auth.js';
export { createMemoryAuditAdapter } from './adapters/audit.js';

// Crypto
export type { CryptoEngine } from './crypto/index.js';
export { getCryptoEngine, setCryptoEngine, DefaultCryptoEngine } from './crypto/index.js';

// Vault
export type { VaultManager, VaultManagerConfig } from './vault/index.js';
export { createVaultManager } from './vault/index.js';

// Identity
export type { IdentityManager, IdentityManagerConfig } from './identity/index.js';
export { createIdentityManager } from './identity/index.js';
