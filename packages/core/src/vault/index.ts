/**
 * Vault Manager
 *
 * Handles all secret management operations:
 * - Projects CRUD
 * - Environments CRUD
 * - Secrets CRUD (encrypted)
 * - Bulk import/export
 */

import type { StorageAdapter } from '../adapters/storage.js';
import type { AuditAdapter } from '../adapters/audit.js';
import type { CryptoEngine } from '../crypto/index.js';
import type { Project, Environment, SecretMetadata, Secret } from '../types.js';

export interface VaultManagerConfig {
  storage: StorageAdapter;
  crypto: CryptoEngine;
  audit?: AuditAdapter;
  userId: string;
  encryptionKey: CryptoKey;
}

export interface VaultManager {
  // Projects
  createProject(name: string, slug?: string): Promise<Project>;
  getProject(slug: string): Promise<Project | null>;
  listProjects(): Promise<Project[]>;
  updateProject(slug: string, updates: { name?: string }): Promise<Project>;
  deleteProject(slug: string): Promise<void>;

  // Environments
  createEnvironment(projectSlug: string, name: string): Promise<Environment>;
  getEnvironment(projectSlug: string, name: string): Promise<Environment | null>;
  listEnvironments(projectSlug: string): Promise<Environment[]>;
  deleteEnvironment(projectSlug: string, name: string): Promise<void>;

  // Secrets
  setSecret(projectSlug: string, env: string, key: string, value: string): Promise<void>;
  getSecret(projectSlug: string, env: string, key: string): Promise<string | null>;
  listSecrets(projectSlug: string, env: string): Promise<SecretMetadata[]>;
  deleteSecret(projectSlug: string, env: string, key: string): Promise<void>;

  // Bulk operations
  exportSecrets(projectSlug: string, env: string): Promise<Record<string, string>>;
  importSecrets(
    projectSlug: string,
    env: string,
    secrets: Record<string, string>,
    options?: { overwrite?: boolean }
  ): Promise<{ created: number; updated: number; skipped: number }>;
}

// ============================================================================
// Implementation
// ============================================================================

export function createVaultManager(config: VaultManagerConfig): VaultManager {
  const { storage, crypto, audit, userId, encryptionKey } = config;

  // Helper to create slug from name
  function slugify(name: string): string {
    return name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');
  }

  // Helper to log audit events
  async function logAudit(
    action: 'create' | 'read' | 'update' | 'delete',
    resource: 'project' | 'environment' | 'secret',
    resourceId?: string,
    metadata?: Record<string, unknown>
  ): Promise<void> {
    if (audit) {
      await audit.log({
        timestamp: new Date(),
        userId,
        action,
        resource,
        resourceId,
        metadata,
      });
    }
  }

  return {
    // -------------------------------------------------------------------------
    // Projects
    // -------------------------------------------------------------------------

    async createProject(name: string, slug?: string): Promise<Project> {
      const projectSlug = slug || slugify(name);
      const existing = await storage.getProject(userId, projectSlug);
      if (existing) {
        throw new Error(`Project with slug "${projectSlug}" already exists`);
      }

      const now = new Date();
      const project = {
        id: crypto.randomUUID(),
        userId,
        slug: projectSlug,
        name,
        createdAt: now,
        updatedAt: now,
      };

      await storage.saveProject(project);

      // Create default environments
      for (const envName of ['development', 'staging', 'production']) {
        await storage.saveEnvironment({
          id: crypto.randomUUID(),
          projectId: project.id,
          name: envName,
          createdAt: now,
        });
      }

      await logAudit('create', 'project', project.id, { name, slug: projectSlug });

      return {
        id: project.id,
        slug: project.slug,
        name: project.name,
        createdAt: project.createdAt,
        updatedAt: project.updatedAt,
      };
    },

    async getProject(slug: string): Promise<Project | null> {
      const project = await storage.getProject(userId, slug);
      if (!project) return null;

      return {
        id: project.id,
        slug: project.slug,
        name: project.name,
        createdAt: project.createdAt,
        updatedAt: project.updatedAt,
      };
    },

    async listProjects(): Promise<Project[]> {
      const projects = await storage.listProjects(userId);
      return projects.map((p) => ({
        id: p.id,
        slug: p.slug,
        name: p.name,
        createdAt: p.createdAt,
        updatedAt: p.updatedAt,
      }));
    },

    async updateProject(slug: string, updates: { name?: string }): Promise<Project> {
      const project = await storage.getProject(userId, slug);
      if (!project) {
        throw new Error(`Project "${slug}" not found`);
      }

      const updated = {
        ...project,
        ...updates,
        updatedAt: new Date(),
      };

      await storage.saveProject(updated);
      await logAudit('update', 'project', project.id, updates);

      return {
        id: updated.id,
        slug: updated.slug,
        name: updated.name,
        createdAt: updated.createdAt,
        updatedAt: updated.updatedAt,
      };
    },

    async deleteProject(slug: string): Promise<void> {
      const project = await storage.getProject(userId, slug);
      if (!project) {
        throw new Error(`Project "${slug}" not found`);
      }

      await storage.deleteProject(userId, slug);
      await logAudit('delete', 'project', project.id);
    },

    // -------------------------------------------------------------------------
    // Environments
    // -------------------------------------------------------------------------

    async createEnvironment(projectSlug: string, name: string): Promise<Environment> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const existing = await storage.getEnvironment(project.id, name);
      if (existing) {
        throw new Error(`Environment "${name}" already exists in project "${projectSlug}"`);
      }

      const env = {
        id: crypto.randomUUID(),
        projectId: project.id,
        name,
        createdAt: new Date(),
      };

      await storage.saveEnvironment(env);
      await logAudit('create', 'environment', env.id, { projectSlug, name });

      return {
        id: env.id,
        projectId: env.projectId,
        name: env.name,
        createdAt: env.createdAt,
      };
    },

    async getEnvironment(projectSlug: string, name: string): Promise<Environment | null> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) return null;

      const env = await storage.getEnvironment(project.id, name);
      if (!env) return null;

      return {
        id: env.id,
        projectId: env.projectId,
        name: env.name,
        createdAt: env.createdAt,
      };
    },

    async listEnvironments(projectSlug: string): Promise<Environment[]> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const envs = await storage.listEnvironments(project.id);
      return envs.map((e) => ({
        id: e.id,
        projectId: e.projectId,
        name: e.name,
        createdAt: e.createdAt,
      }));
    },

    async deleteEnvironment(projectSlug: string, name: string): Promise<void> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const env = await storage.getEnvironment(project.id, name);
      if (!env) {
        throw new Error(`Environment "${name}" not found in project "${projectSlug}"`);
      }

      await storage.deleteEnvironment(project.id, name);
      await logAudit('delete', 'environment', env.id);
    },

    // -------------------------------------------------------------------------
    // Secrets
    // -------------------------------------------------------------------------

    async setSecret(projectSlug: string, env: string, key: string, value: string): Promise<void> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const environment = await storage.getEnvironment(project.id, env);
      if (!environment) {
        throw new Error(`Environment "${env}" not found in project "${projectSlug}"`);
      }

      // Check if secret already exists
      const existing = await storage.getSecret(environment.id, key);
      const now = new Date();

      // Encrypt the value
      const encrypted = await crypto.encrypt(value, encryptionKey);

      const secret = {
        id: existing?.id || crypto.randomUUID(),
        environmentId: environment.id,
        key,
        encrypted,
        version: (existing?.version || 0) + 1,
        createdBy: userId,
        createdAt: existing?.createdAt || now,
        updatedAt: now,
      };

      await storage.saveSecret(secret);
      await logAudit(existing ? 'update' : 'create', 'secret', secret.id, {
        projectSlug,
        env,
        key,
        version: secret.version,
      });
    },

    async getSecret(projectSlug: string, env: string, key: string): Promise<string | null> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) return null;

      const environment = await storage.getEnvironment(project.id, env);
      if (!environment) return null;

      const secret = await storage.getSecret(environment.id, key);
      if (!secret) return null;

      // Decrypt the value
      const value = await crypto.decrypt(secret.encrypted, encryptionKey);

      await logAudit('read', 'secret', secret.id, { projectSlug, env, key });

      return value;
    },

    async listSecrets(projectSlug: string, env: string): Promise<SecretMetadata[]> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const environment = await storage.getEnvironment(project.id, env);
      if (!environment) {
        throw new Error(`Environment "${env}" not found in project "${projectSlug}"`);
      }

      const secrets = await storage.listSecrets(environment.id);

      return secrets.map((s) => ({
        key: s.key,
        version: s.version,
        createdAt: s.createdAt,
        updatedAt: s.updatedAt,
        createdBy: s.createdBy,
      }));
    },

    async deleteSecret(projectSlug: string, env: string, key: string): Promise<void> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const environment = await storage.getEnvironment(project.id, env);
      if (!environment) {
        throw new Error(`Environment "${env}" not found in project "${projectSlug}"`);
      }

      const secret = await storage.getSecret(environment.id, key);
      if (!secret) {
        throw new Error(`Secret "${key}" not found`);
      }

      await storage.deleteSecret(environment.id, key);
      await logAudit('delete', 'secret', secret.id, { projectSlug, env, key });
    },

    // -------------------------------------------------------------------------
    // Bulk Operations
    // -------------------------------------------------------------------------

    async exportSecrets(projectSlug: string, env: string): Promise<Record<string, string>> {
      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const environment = await storage.getEnvironment(project.id, env);
      if (!environment) {
        throw new Error(`Environment "${env}" not found in project "${projectSlug}"`);
      }

      const secrets = await storage.listSecrets(environment.id);
      const result: Record<string, string> = {};

      for (const secret of secrets) {
        const value = await crypto.decrypt(secret.encrypted, encryptionKey);
        result[secret.key] = value;
      }

      await logAudit('read', 'secret', undefined, {
        projectSlug,
        env,
        action: 'export',
        count: secrets.length,
      });

      return result;
    },

    async importSecrets(
      projectSlug: string,
      env: string,
      secrets: Record<string, string>,
      options: { overwrite?: boolean } = {}
    ): Promise<{ created: number; updated: number; skipped: number }> {
      const { overwrite = true } = options;

      const project = await storage.getProject(userId, projectSlug);
      if (!project) {
        throw new Error(`Project "${projectSlug}" not found`);
      }

      const environment = await storage.getEnvironment(project.id, env);
      if (!environment) {
        throw new Error(`Environment "${env}" not found in project "${projectSlug}"`);
      }

      let created = 0;
      let updated = 0;
      let skipped = 0;

      for (const [key, value] of Object.entries(secrets)) {
        const existing = await storage.getSecret(environment.id, key);

        if (existing && !overwrite) {
          skipped++;
          continue;
        }

        const now = new Date();
        const encrypted = await crypto.encrypt(value, encryptionKey);

        await storage.saveSecret({
          id: existing?.id || crypto.randomUUID(),
          environmentId: environment.id,
          key,
          encrypted,
          version: (existing?.version || 0) + 1,
          createdBy: userId,
          createdAt: existing?.createdAt || now,
          updatedAt: now,
        });

        if (existing) {
          updated++;
        } else {
          created++;
        }
      }

      await logAudit('create', 'secret', undefined, {
        projectSlug,
        env,
        action: 'import',
        created,
        updated,
        skipped,
      });

      return { created, updated, skipped };
    },
  };
}
