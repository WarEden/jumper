/**
 * Jumper - Main Entry Point
 *
 * The Jumper class is the main interface for interacting with the secrets manager.
 * It coordinates the crypto engine, storage adapter, and auth adapter.
 */

import type { StorageAdapter } from './adapters/storage.js';
import type { AuthAdapter } from './adapters/auth.js';
import type { AuditAdapter } from './adapters/audit.js';
import { getCryptoEngine, type CryptoEngine } from './crypto/index.js';
import { createVaultManager, type VaultManager } from './vault/index.js';
import { createIdentityManager, type IdentityManager } from './identity/index.js';
import type { AuthUser, Project, SecretMetadata } from './types.js';

// ============================================================================
// Configuration
// ============================================================================

export interface JumperConfig {
  /** Storage adapter for persisting data */
  storage: StorageAdapter;

  /** Auth adapter for authentication */
  auth: AuthAdapter;

  /** Optional crypto engine (uses default if not provided) */
  crypto?: CryptoEngine;

  /** Optional audit adapter for logging */
  audit?: AuditAdapter;

  /** Server secret for key derivation (required for encryption) */
  serverSecret: string;
}

// ============================================================================
// Jumper Session
// ============================================================================

export interface JumperSession {
  user: AuthUser;
  mnemonic: string;
  encryptionKey: CryptoKey;
  vault: VaultManager;
}

// ============================================================================
// Jumper Class
// ============================================================================

export class Jumper {
  private config: Required<Omit<JumperConfig, 'audit'>> & { audit?: AuditAdapter };
  private identityManager: IdentityManager;
  private currentSession: JumperSession | null = null;

  constructor(config: JumperConfig) {
    this.config = {
      storage: config.storage,
      auth: config.auth,
      crypto: config.crypto ?? getCryptoEngine(),
      audit: config.audit,
      serverSecret: config.serverSecret,
    };

    this.identityManager = createIdentityManager({
      storage: this.config.storage,
      crypto: this.config.crypto,
      audit: this.config.audit,
      serverSecret: this.config.serverSecret,
    });
  }

  // ---------------------------------------------------------------------------
  // Accessors
  // ---------------------------------------------------------------------------

  get storage(): StorageAdapter {
    return this.config.storage;
  }

  get auth(): AuthAdapter {
    return this.config.auth;
  }

  get crypto(): CryptoEngine {
    return this.config.crypto;
  }

  get identity(): IdentityManager {
    return this.identityManager;
  }

  get session(): JumperSession | null {
    return this.currentSession;
  }

  get vault(): VaultManager {
    if (!this.currentSession) {
      throw new Error('Not authenticated. Call login() first.');
    }
    return this.currentSession.vault;
  }

  // ---------------------------------------------------------------------------
  // Authentication
  // ---------------------------------------------------------------------------

  /**
   * Check if there's an active session
   */
  isAuthenticated(): boolean {
    return this.currentSession !== null;
  }

  /**
   * Get the current user, or null if not authenticated
   */
  async getCurrentUser(): Promise<AuthUser | null> {
    return this.config.auth.getCurrentUser();
  }

  /**
   * Start a session with OAuth credentials.
   * This should be called after successful OAuth callback.
   *
   * @param userId - The user's ID
   * @param oauthProvider - The OAuth provider used ('github' | 'google')
   * @param oauthSub - The OAuth subject ID from the provider
   */
  async startSession(userId: string, oauthProvider: string, oauthSub: string): Promise<JumperSession> {
    // Check if identity exists
    const existingIdentity = await this.identityManager.getIdentity(userId);

    let mnemonic: string;

    if (existingIdentity) {
      // Existing user - decrypt their mnemonic
      mnemonic = await this.identityManager.decryptMnemonic(userId, oauthProvider, oauthSub);
    } else {
      // New user - initialize identity
      await this.identityManager.initializeIdentity(userId, oauthProvider, oauthSub);
      mnemonic = await this.identityManager.decryptMnemonic(userId, oauthProvider, oauthSub);
    }

    // Derive encryption key from mnemonic
    const seed = await this.config.crypto.mnemonicToSeed(mnemonic);
    const encryptionKey = await this.config.crypto.deriveKey(
      Buffer.from(seed).toString('hex'),
      'jumper-secrets'
    );

    // Create vault manager
    const vault = createVaultManager({
      storage: this.config.storage,
      crypto: this.config.crypto,
      audit: this.config.audit,
      userId,
      encryptionKey,
    });

    // Get user info
    const user = await this.config.auth.getCurrentUser();
    if (!user) {
      throw new Error('Failed to get current user after authentication');
    }

    this.currentSession = {
      user,
      mnemonic,
      encryptionKey,
      vault,
    };

    return this.currentSession;
  }

  /**
   * End the current session
   */
  async endSession(): Promise<void> {
    if (this.currentSession) {
      // Clear sensitive data
      this.currentSession = null;
    }
  }

  // ---------------------------------------------------------------------------
  // Convenience Methods (require active session)
  // ---------------------------------------------------------------------------

  /**
   * Set a secret value
   */
  async setSecret(project: string, env: string, key: string, value: string): Promise<void> {
    return this.vault.setSecret(project, env, key, value);
  }

  /**
   * Get a secret value
   */
  async getSecret(project: string, env: string, key: string): Promise<string | null> {
    return this.vault.getSecret(project, env, key);
  }

  /**
   * List all secrets in an environment (metadata only, no values)
   */
  async listSecrets(project: string, env: string): Promise<SecretMetadata[]> {
    return this.vault.listSecrets(project, env);
  }

  /**
   * Export all secrets as key-value pairs
   */
  async exportSecrets(project: string, env: string): Promise<Record<string, string>> {
    return this.vault.exportSecrets(project, env);
  }

  /**
   * Import secrets from key-value pairs
   */
  async importSecrets(
    project: string,
    env: string,
    secrets: Record<string, string>
  ): Promise<{ created: number; updated: number; skipped: number }> {
    return this.vault.importSecrets(project, env, secrets);
  }

  /**
   * Create a new project
   */
  async createProject(name: string, slug?: string): Promise<Project> {
    return this.vault.createProject(name, slug);
  }

  /**
   * List all projects
   */
  async listProjects(): Promise<Project[]> {
    return this.vault.listProjects();
  }

  /**
   * Delete a secret
   */
  async deleteSecret(project: string, env: string, key: string): Promise<void> {
    return this.vault.deleteSecret(project, env, key);
  }
}

// ============================================================================
// Factory Functions
// ============================================================================

import { createMemoryStorageAdapter } from './adapters/memory.js';
import { createMockAuthAdapter } from './adapters/auth.js';

/**
 * Create a Jumper instance with in-memory storage for testing
 */
export function createTestJumper(options: {
  serverSecret?: string;
  autoLoginUser?: AuthUser;
} = {}): Jumper {
  const { serverSecret = 'test-secret-for-development', autoLoginUser } = options;

  return new Jumper({
    storage: createMemoryStorageAdapter(),
    auth: createMockAuthAdapter({
      users: autoLoginUser ? [autoLoginUser] : undefined,
      autoLoginUserId: autoLoginUser?.id,
    }),
    serverSecret,
  });
}
