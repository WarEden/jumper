/**
 * Core types for Jumper secrets management
 */

// ============================================================================
// Encrypted Data
// ============================================================================

export interface EncryptedData {
  /** Base64 encoded ciphertext */
  ciphertext: string;
  /** Base64 encoded initialization vector */
  iv: string;
  /** Base64 encoded auth tag (for GCM) */
  tag: string;
}

// ============================================================================
// Keypair
// ============================================================================

export interface Keypair {
  /** Public key as base58 or hex string */
  publicKey: string;
  /** Private key as raw bytes */
  privateKey: Uint8Array;
}

// ============================================================================
// Identity
// ============================================================================

export interface Identity {
  userId: string;
  publicKey: string;
  providers: OAuthProviderInfo[];
  createdAt: Date;
  updatedAt: Date;
}

export interface OAuthProviderInfo {
  /** Provider name: 'github' | 'google' */
  name: string;
  /** OAuth subject ID from provider */
  sub: string;
  /** When this provider was linked */
  linkedAt: Date;
}

export interface RecoveryStatus {
  hasGithub: boolean;
  hasGoogle: boolean;
  /** True if at least one provider is linked */
  canRecover: boolean;
}

// ============================================================================
// Projects & Environments
// ============================================================================

export interface Project {
  id: string;
  slug: string;
  name: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface Environment {
  id: string;
  projectId: string;
  name: string;
  createdAt: Date;
}

// ============================================================================
// Secrets
// ============================================================================

export interface SecretMetadata {
  key: string;
  version: number;
  createdAt: Date;
  updatedAt: Date;
  createdBy?: string;
}

export interface Secret extends SecretMetadata {
  value: string;
}

// ============================================================================
// Device Tokens
// ============================================================================

export interface DeviceToken {
  id: string;
  userId: string;
  /** Display prefix like "jp_abc1..." */
  tokenPrefix: string;
  deviceName: string;
  /** Scope to specific project (null = all) */
  projectSlug?: string;
  /** Scope to specific environment (null = all) */
  environment?: string;
  lastUsedAt?: Date;
  expiresAt?: Date;
  createdAt: Date;
}

// ============================================================================
// Auth
// ============================================================================

export interface AuthUser {
  id: string;
  email: string;
  name?: string;
  avatar?: string;
}

export interface OAuthResult {
  provider: string;
  /** Provider's unique user ID */
  sub: string;
  email: string;
  name?: string;
  /** Access token for provider API calls if needed */
  accessToken?: string;
}

export interface SessionToken {
  accessToken: string;
  refreshToken?: string;
  expiresAt: Date;
}

// ============================================================================
// Audit
// ============================================================================

export type AuditAction = 'create' | 'read' | 'update' | 'delete' | 'login' | 'logout' | 'grant' | 'revoke';
export type AuditResource = 'secret' | 'project' | 'environment' | 'identity' | 'device' | 'team';

export interface AuditEntry {
  id: string;
  timestamp: Date;
  userId: string;
  action: AuditAction;
  resource: AuditResource;
  resourceId?: string;
  metadata?: Record<string, unknown>;
  ipAddress?: string;
  userAgent?: string;
}

export interface AuditFilter {
  userId?: string;
  projectId?: string;
  action?: AuditAction;
  resource?: AuditResource;
  since?: Date;
  until?: Date;
  limit?: number;
  offset?: number;
}
