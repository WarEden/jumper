/**
 * Storage Adapter Interface
 *
 * Implement this interface to connect Jumper to different backends:
 * - MemoryStorageAdapter (testing)
 * - FileStorageAdapter (CLI local storage)
 * - PostgresStorageAdapter (production)
 * - SupabaseStorageAdapter (serverless)
 */

import type { EncryptedData } from '../types.js';

// ============================================================================
// Stored Data Types (what gets persisted)
// ============================================================================

export interface StoredIdentity {
  userId: string;
  /** Public key derived from mnemonic */
  publicKey: string;
  /** Encrypted mnemonic blobs keyed by OAuth provider */
  encryptedBlobs: Record<string, EncryptedData>;
  createdAt: Date;
  updatedAt: Date;
}

export interface StoredProject {
  id: string;
  userId: string;
  slug: string;
  name: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface StoredEnvironment {
  id: string;
  projectId: string;
  name: string;
  createdAt: Date;
}

export interface StoredSecret {
  id: string;
  environmentId: string;
  key: string;
  /** Encrypted secret value */
  encrypted: EncryptedData;
  version: number;
  createdBy?: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface StoredDeviceToken {
  id: string;
  userId: string;
  /** bcrypt hash of the token */
  tokenHash: string;
  /** Display prefix like "jp_abc1..." */
  tokenPrefix: string;
  deviceName: string;
  /** Scope to specific project (null = all) */
  projectId?: string;
  /** Scope to specific environment (null = all) */
  environment?: string;
  lastUsedAt?: Date;
  expiresAt?: Date;
  createdAt: Date;
}

export interface StoredTeamMember {
  id: string;
  projectId: string;
  userId: string;
  role: 'owner' | 'admin' | 'member' | 'viewer';
  invitedBy?: string;
  invitedAt: Date;
  acceptedAt?: Date;
}

// ============================================================================
// Storage Adapter Interface
// ============================================================================

export interface StorageAdapter {
  // ---------------------------------------------------------------------------
  // Identity
  // ---------------------------------------------------------------------------

  /** Save or update identity */
  saveIdentity(identity: StoredIdentity): Promise<void>;

  /** Get identity by user ID */
  getIdentity(userId: string): Promise<StoredIdentity | null>;

  /** Update identity fields */
  updateIdentity(userId: string, updates: Partial<StoredIdentity>): Promise<void>;

  // ---------------------------------------------------------------------------
  // Projects
  // ---------------------------------------------------------------------------

  /** Create or update project */
  saveProject(project: StoredProject): Promise<void>;

  /** Get project by user ID and slug */
  getProject(userId: string, slug: string): Promise<StoredProject | null>;

  /** Get project by ID */
  getProjectById(projectId: string): Promise<StoredProject | null>;

  /** List all projects for a user */
  listProjects(userId: string): Promise<StoredProject[]>;

  /** Delete project and all its data */
  deleteProject(userId: string, slug: string): Promise<void>;

  // ---------------------------------------------------------------------------
  // Environments
  // ---------------------------------------------------------------------------

  /** Create or update environment */
  saveEnvironment(env: StoredEnvironment): Promise<void>;

  /** Get environment by project ID and name */
  getEnvironment(projectId: string, name: string): Promise<StoredEnvironment | null>;

  /** List all environments for a project */
  listEnvironments(projectId: string): Promise<StoredEnvironment[]>;

  /** Delete environment and all its secrets */
  deleteEnvironment(projectId: string, name: string): Promise<void>;

  // ---------------------------------------------------------------------------
  // Secrets
  // ---------------------------------------------------------------------------

  /** Create or update secret */
  saveSecret(secret: StoredSecret): Promise<void>;

  /** Get secret by environment ID and key */
  getSecret(environmentId: string, key: string): Promise<StoredSecret | null>;

  /** List all secrets for an environment */
  listSecrets(environmentId: string): Promise<StoredSecret[]>;

  /** Delete a secret */
  deleteSecret(environmentId: string, key: string): Promise<void>;

  // ---------------------------------------------------------------------------
  // Device Tokens
  // ---------------------------------------------------------------------------

  /** Save device token */
  saveDeviceToken(token: StoredDeviceToken): Promise<void>;

  /** Get device token by hash */
  getDeviceTokenByHash(tokenHash: string): Promise<StoredDeviceToken | null>;

  /** List all device tokens for a user */
  listDeviceTokens(userId: string): Promise<StoredDeviceToken[]>;

  /** Delete device token */
  deleteDeviceToken(id: string): Promise<void>;

  /** Update last used timestamp */
  touchDeviceToken(id: string): Promise<void>;

  // ---------------------------------------------------------------------------
  // Team Members (optional - for collaboration features)
  // ---------------------------------------------------------------------------

  /** Add team member to project */
  saveTeamMember?(member: StoredTeamMember): Promise<void>;

  /** Get team member */
  getTeamMember?(projectId: string, userId: string): Promise<StoredTeamMember | null>;

  /** List team members for a project */
  listTeamMembers?(projectId: string): Promise<StoredTeamMember[]>;

  /** Remove team member from project */
  deleteTeamMember?(projectId: string, userId: string): Promise<void>;
}
