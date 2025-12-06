/**
 * Identity Manager
 *
 * Handles user identity and key management:
 * - Initialize identity (first OAuth login)
 * - Link additional OAuth providers (for recovery)
 * - Recover identity with linked provider
 * - Get encryption keys derived from identity
 */

import type { StorageAdapter, StoredIdentity } from '../adapters/storage.js';
import type { AuditAdapter } from '../adapters/audit.js';
import type { CryptoEngine } from '../crypto/index.js';
import type { Identity, RecoveryStatus, OAuthProviderInfo } from '../types.js';

export interface IdentityManagerConfig {
  storage: StorageAdapter;
  crypto: CryptoEngine;
  audit?: AuditAdapter;
  /** Server-side secret for key derivation (should be from env var) */
  serverSecret: string;
}

export interface IdentityManager {
  /**
   * Initialize a new identity for a user.
   * Called on first OAuth login. Generates mnemonic and encrypts with OAuth-derived key.
   */
  initializeIdentity(userId: string, oauthProvider: string, oauthSub: string): Promise<Identity>;

  /**
   * Get existing identity for a user.
   */
  getIdentity(userId: string): Promise<Identity | null>;

  /**
   * Link an additional OAuth provider to existing identity.
   * Requires the user to already be authenticated (have their encryption key).
   */
  linkOAuthProvider(
    userId: string,
    provider: string,
    oauthSub: string,
    existingMnemonic: string
  ): Promise<void>;

  /**
   * Check recovery status - which providers are linked.
   */
  getRecoveryStatus(userId: string): Promise<RecoveryStatus>;

  /**
   * Recover identity using a linked OAuth provider.
   * Returns the decrypted mnemonic if successful.
   */
  recoverWithProvider(userId: string, provider: string, oauthSub: string): Promise<string>;

  /**
   * Derive the user's encryption key from their OAuth credentials.
   * Used for encrypting/decrypting secrets.
   */
  deriveEncryptionKey(oauthSub: string): Promise<CryptoKey>;

  /**
   * Decrypt mnemonic using OAuth-derived key.
   * Used when user logs in to get their mnemonic for key derivation.
   */
  decryptMnemonic(userId: string, provider: string, oauthSub: string): Promise<string>;
}

// ============================================================================
// Implementation
// ============================================================================

export function createIdentityManager(config: IdentityManagerConfig): IdentityManager {
  const { storage, crypto, audit, serverSecret } = config;

  // Helper to log audit events
  async function logAudit(
    action: 'create' | 'update' | 'login',
    userId: string,
    metadata?: Record<string, unknown>
  ): Promise<void> {
    if (audit) {
      await audit.log({
        timestamp: new Date(),
        userId,
        action,
        resource: 'identity',
        resourceId: userId,
        metadata,
      });
    }
  }

  return {
    async initializeIdentity(
      userId: string,
      oauthProvider: string,
      oauthSub: string
    ): Promise<Identity> {
      // Check if identity already exists
      const existing = await storage.getIdentity(userId);
      if (existing) {
        throw new Error('Identity already exists for this user');
      }

      // Generate new mnemonic
      const mnemonic = crypto.generateMnemonic();

      // Derive encryption key from OAuth sub + server secret
      const encryptionKey = await crypto.deriveKey(oauthSub, serverSecret);

      // Encrypt mnemonic
      const encryptedBlob = await crypto.encrypt(mnemonic, encryptionKey);

      // Derive public key from mnemonic
      const seed = await crypto.mnemonicToSeed(mnemonic);
      const keypair = await crypto.deriveKeypair(seed, 0);

      const now = new Date();
      const identity: StoredIdentity = {
        userId,
        publicKey: keypair.publicKey,
        encryptedBlobs: {
          [oauthProvider]: encryptedBlob,
        },
        createdAt: now,
        updatedAt: now,
      };

      await storage.saveIdentity(identity);
      await logAudit('create', userId, { provider: oauthProvider });

      return {
        userId,
        publicKey: keypair.publicKey,
        providers: [
          {
            name: oauthProvider,
            sub: oauthSub,
            linkedAt: now,
          },
        ],
        createdAt: now,
        updatedAt: now,
      };
    },

    async getIdentity(userId: string): Promise<Identity | null> {
      const stored = await storage.getIdentity(userId);
      if (!stored) return null;

      // Convert stored format to Identity
      const providers: OAuthProviderInfo[] = Object.keys(stored.encryptedBlobs).map((name) => ({
        name,
        sub: '', // We don't store the sub for security
        linkedAt: stored.updatedAt, // Approximate
      }));

      return {
        userId: stored.userId,
        publicKey: stored.publicKey,
        providers,
        createdAt: stored.createdAt,
        updatedAt: stored.updatedAt,
      };
    },

    async linkOAuthProvider(
      userId: string,
      provider: string,
      oauthSub: string,
      existingMnemonic: string
    ): Promise<void> {
      const stored = await storage.getIdentity(userId);
      if (!stored) {
        throw new Error('Identity not found');
      }

      if (stored.encryptedBlobs[provider]) {
        throw new Error(`Provider "${provider}" is already linked`);
      }

      // Derive encryption key from new OAuth sub
      const encryptionKey = await crypto.deriveKey(oauthSub, serverSecret);

      // Encrypt mnemonic with new key
      const encryptedBlob = await crypto.encrypt(existingMnemonic, encryptionKey);

      // Update identity
      await storage.updateIdentity(userId, {
        encryptedBlobs: {
          ...stored.encryptedBlobs,
          [provider]: encryptedBlob,
        },
        updatedAt: new Date(),
      });

      await logAudit('update', userId, { action: 'link_provider', provider });
    },

    async getRecoveryStatus(userId: string): Promise<RecoveryStatus> {
      const stored = await storage.getIdentity(userId);
      if (!stored) {
        return {
          hasGithub: false,
          hasGoogle: false,
          canRecover: false,
        };
      }

      const hasGithub = 'github' in stored.encryptedBlobs;
      const hasGoogle = 'google' in stored.encryptedBlobs;

      return {
        hasGithub,
        hasGoogle,
        canRecover: hasGithub || hasGoogle,
      };
    },

    async recoverWithProvider(userId: string, provider: string, oauthSub: string): Promise<string> {
      const stored = await storage.getIdentity(userId);
      if (!stored) {
        throw new Error('Identity not found');
      }

      const encryptedBlob = stored.encryptedBlobs[provider];
      if (!encryptedBlob) {
        throw new Error(`Provider "${provider}" is not linked to this identity`);
      }

      // Derive encryption key from OAuth sub
      const encryptionKey = await crypto.deriveKey(oauthSub, serverSecret);

      // Decrypt mnemonic
      try {
        const mnemonic = await crypto.decrypt(encryptedBlob, encryptionKey);
        await logAudit('login', userId, { action: 'recover', provider });
        return mnemonic;
      } catch {
        throw new Error('Failed to decrypt identity - OAuth credentials may be incorrect');
      }
    },

    async deriveEncryptionKey(oauthSub: string): Promise<CryptoKey> {
      return crypto.deriveKey(oauthSub, serverSecret);
    },

    async decryptMnemonic(userId: string, provider: string, oauthSub: string): Promise<string> {
      const stored = await storage.getIdentity(userId);
      if (!stored) {
        throw new Error('Identity not found');
      }

      const encryptedBlob = stored.encryptedBlobs[provider];
      if (!encryptedBlob) {
        throw new Error(`Provider "${provider}" is not linked to this identity`);
      }

      // Derive encryption key from OAuth sub
      const encryptionKey = await crypto.deriveKey(oauthSub, serverSecret);

      // Decrypt mnemonic
      try {
        const mnemonic = await crypto.decrypt(encryptedBlob, encryptionKey);
        await logAudit('login', userId, { provider });
        return mnemonic;
      } catch {
        throw new Error('Failed to decrypt identity');
      }
    },
  };
}
