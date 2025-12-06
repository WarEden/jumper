/**
 * CLI Client
 *
 * This client can work in two modes:
 * 1. Local mode: Uses @jumper/core directly with file storage (offline capable)
 * 2. API mode: Calls a remote Jumper API server
 *
 * For now, we implement local mode with file storage.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  Jumper,
  createMemoryStorageAdapter,
  createMockAuthAdapter,
  type StorageAdapter,
  type StoredIdentity,
  type StoredProject,
  type StoredEnvironment,
  type StoredSecret,
  type StoredDeviceToken,
  type Project,
  type Environment,
  type SecretMetadata,
} from '@jumper/core';
import { loadCredentials, getJumperDir } from './config.js';

// ============================================================================
// File Storage Adapter (for CLI local mode)
// ============================================================================

function createFileStorageAdapter(basePath: string): StorageAdapter {
  // Ensure directories exist
  const dirs = ['identities', 'projects', 'environments', 'secrets', 'tokens'];
  for (const dir of dirs) {
    const dirPath = path.join(basePath, dir);
    if (!fs.existsSync(dirPath)) {
      fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    }
  }

  function readJson<T>(filePath: string): T | null {
    try {
      if (fs.existsSync(filePath)) {
        return JSON.parse(fs.readFileSync(filePath, 'utf-8'));
      }
    } catch {
      // Ignore errors
    }
    return null;
  }

  function writeJson(filePath: string, data: unknown): void {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), { mode: 0o600 });
  }

  function deleteFile(filePath: string): void {
    try {
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
    } catch {
      // Ignore errors
    }
  }

  return {
    // Identity
    async saveIdentity(identity: StoredIdentity): Promise<void> {
      writeJson(path.join(basePath, 'identities', `${identity.userId}.json`), identity);
    },

    async getIdentity(userId: string): Promise<StoredIdentity | null> {
      return readJson(path.join(basePath, 'identities', `${userId}.json`));
    },

    async updateIdentity(userId: string, updates: Partial<StoredIdentity>): Promise<void> {
      const existing = await this.getIdentity(userId);
      if (existing) {
        writeJson(path.join(basePath, 'identities', `${userId}.json`), {
          ...existing,
          ...updates,
        });
      }
    },

    // Projects
    async saveProject(project: StoredProject): Promise<void> {
      writeJson(path.join(basePath, 'projects', `${project.id}.json`), project);
    },

    async getProject(userId: string, slug: string): Promise<StoredProject | null> {
      const projects = await this.listProjects(userId);
      return projects.find((p) => p.slug === slug) ?? null;
    },

    async getProjectById(projectId: string): Promise<StoredProject | null> {
      return readJson(path.join(basePath, 'projects', `${projectId}.json`));
    },

    async listProjects(userId: string): Promise<StoredProject[]> {
      const dir = path.join(basePath, 'projects');
      const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
      const projects: StoredProject[] = [];

      for (const file of files) {
        const project = readJson<StoredProject>(path.join(dir, file));
        if (project && project.userId === userId) {
          projects.push(project);
        }
      }

      return projects;
    },

    async deleteProject(userId: string, slug: string): Promise<void> {
      const project = await this.getProject(userId, slug);
      if (project) {
        // Delete environments and secrets
        const envs = await this.listEnvironments(project.id);
        for (const env of envs) {
          await this.deleteEnvironment(project.id, env.name);
        }
        deleteFile(path.join(basePath, 'projects', `${project.id}.json`));
      }
    },

    // Environments
    async saveEnvironment(env: StoredEnvironment): Promise<void> {
      writeJson(path.join(basePath, 'environments', `${env.id}.json`), env);
    },

    async getEnvironment(projectId: string, name: string): Promise<StoredEnvironment | null> {
      const envs = await this.listEnvironments(projectId);
      return envs.find((e) => e.name === name) ?? null;
    },

    async listEnvironments(projectId: string): Promise<StoredEnvironment[]> {
      const dir = path.join(basePath, 'environments');
      const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
      const envs: StoredEnvironment[] = [];

      for (const file of files) {
        const env = readJson<StoredEnvironment>(path.join(dir, file));
        if (env && env.projectId === projectId) {
          envs.push(env);
        }
      }

      return envs;
    },

    async deleteEnvironment(projectId: string, name: string): Promise<void> {
      const env = await this.getEnvironment(projectId, name);
      if (env) {
        // Delete all secrets in this environment
        const secrets = await this.listSecrets(env.id);
        for (const secret of secrets) {
          await this.deleteSecret(env.id, secret.key);
        }
        deleteFile(path.join(basePath, 'environments', `${env.id}.json`));
      }
    },

    // Secrets
    async saveSecret(secret: StoredSecret): Promise<void> {
      writeJson(path.join(basePath, 'secrets', `${secret.id}.json`), secret);
    },

    async getSecret(environmentId: string, key: string): Promise<StoredSecret | null> {
      const secrets = await this.listSecrets(environmentId);
      return secrets.find((s) => s.key === key) ?? null;
    },

    async listSecrets(environmentId: string): Promise<StoredSecret[]> {
      const dir = path.join(basePath, 'secrets');
      const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
      const secrets: StoredSecret[] = [];

      for (const file of files) {
        const secret = readJson<StoredSecret>(path.join(dir, file));
        if (secret && secret.environmentId === environmentId) {
          secrets.push(secret);
        }
      }

      return secrets;
    },

    async deleteSecret(environmentId: string, key: string): Promise<void> {
      const secret = await this.getSecret(environmentId, key);
      if (secret) {
        deleteFile(path.join(basePath, 'secrets', `${secret.id}.json`));
      }
    },

    // Device Tokens
    async saveDeviceToken(token: StoredDeviceToken): Promise<void> {
      writeJson(path.join(basePath, 'tokens', `${token.id}.json`), token);
    },

    async getDeviceTokenByHash(tokenHash: string): Promise<StoredDeviceToken | null> {
      const dir = path.join(basePath, 'tokens');
      const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));

      for (const file of files) {
        const token = readJson<StoredDeviceToken>(path.join(dir, file));
        if (token && token.tokenHash === tokenHash) {
          return token;
        }
      }

      return null;
    },

    async listDeviceTokens(userId: string): Promise<StoredDeviceToken[]> {
      const dir = path.join(basePath, 'tokens');
      const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
      const tokens: StoredDeviceToken[] = [];

      for (const file of files) {
        const token = readJson<StoredDeviceToken>(path.join(dir, file));
        if (token && token.userId === userId) {
          tokens.push(token);
        }
      }

      return tokens;
    },

    async deleteDeviceToken(id: string): Promise<void> {
      deleteFile(path.join(basePath, 'tokens', `${id}.json`));
    },

    async touchDeviceToken(id: string): Promise<void> {
      const filePath = path.join(basePath, 'tokens', `${id}.json`);
      const token = readJson<StoredDeviceToken>(filePath);
      if (token) {
        token.lastUsedAt = new Date();
        writeJson(filePath, token);
      }
    },
  };
}

// ============================================================================
// Client Interface
// ============================================================================

export interface JumperClient {
  // Projects
  createProject(name: string, slug?: string): Promise<Project>;
  getProject(slug: string): Promise<Project | null>;
  listProjects(): Promise<Project[]>;
  deleteProject(slug: string): Promise<void>;

  // Environments
  createEnvironment(projectSlug: string, name: string): Promise<Environment>;
  listEnvironments(projectSlug: string): Promise<Environment[]>;
  deleteEnvironment(projectSlug: string, name: string): Promise<void>;

  // Secrets
  setSecret(projectSlug: string, env: string, key: string, value: string): Promise<void>;
  getSecret(projectSlug: string, env: string, key: string): Promise<string | null>;
  listSecrets(projectSlug: string, env: string): Promise<SecretMetadata[]>;
  deleteSecret(projectSlug: string, env: string, key: string): Promise<void>;
  exportSecrets(projectSlug: string, env: string): Promise<Record<string, string>>;
  importSecrets(
    projectSlug: string,
    env: string,
    secrets: Record<string, string>
  ): Promise<{ created: number; updated: number; skipped: number }>;
}

// ============================================================================
// Get Client
// ============================================================================

let cachedClient: JumperClient | null = null;

export async function getClient(): Promise<JumperClient> {
  if (cachedClient) {
    return cachedClient;
  }

  const creds = loadCredentials();
  if (!creds) {
    throw new Error('Not logged in');
  }

  // Create file storage in ~/.jumper/data
  const dataPath = path.join(getJumperDir(), 'data');
  const storage = createFileStorageAdapter(dataPath);

  // Create mock auth (we're already authenticated via device token)
  const auth = createMockAuthAdapter({
    users: [{ id: creds.userId, email: creds.userEmail }],
    autoLoginUserId: creds.userId,
  });

  // Create Jumper instance
  const jumper = new Jumper({
    storage,
    auth,
    serverSecret: 'local-cli-secret', // For local mode, this is fine
  });

  // Start session
  await jumper.startSession(creds.userId, 'mock', `mock|${creds.userEmail}`);

  // Return vault as client
  cachedClient = jumper.vault;
  return cachedClient;
}
