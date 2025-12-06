/**
 * In-Memory Storage Adapter
 *
 * Useful for:
 * - Unit testing
 * - Development without a database
 * - Quick prototyping
 */

import type {
  StorageAdapter,
  StoredIdentity,
  StoredProject,
  StoredEnvironment,
  StoredSecret,
  StoredDeviceToken,
  StoredTeamMember,
} from './storage.js';

export function createMemoryStorageAdapter(): StorageAdapter {
  const identities = new Map<string, StoredIdentity>();
  const projects = new Map<string, StoredProject>(); // keyed by id
  const projectsByUserSlug = new Map<string, string>(); // "userId:slug" -> projectId
  const environments = new Map<string, StoredEnvironment>(); // keyed by id
  const envByProjectName = new Map<string, string>(); // "projectId:name" -> envId
  const secrets = new Map<string, StoredSecret>(); // keyed by id
  const secretByEnvKey = new Map<string, string>(); // "envId:key" -> secretId
  const deviceTokens = new Map<string, StoredDeviceToken>(); // keyed by id
  const tokensByHash = new Map<string, string>(); // hash -> tokenId
  const teamMembers = new Map<string, StoredTeamMember>(); // keyed by id
  const memberByProjectUser = new Map<string, string>(); // "projectId:userId" -> memberId

  return {
    // -------------------------------------------------------------------------
    // Identity
    // -------------------------------------------------------------------------

    async saveIdentity(identity: StoredIdentity): Promise<void> {
      identities.set(identity.userId, identity);
    },

    async getIdentity(userId: string): Promise<StoredIdentity | null> {
      return identities.get(userId) ?? null;
    },

    async updateIdentity(userId: string, updates: Partial<StoredIdentity>): Promise<void> {
      const existing = identities.get(userId);
      if (existing) {
        identities.set(userId, { ...existing, ...updates, updatedAt: new Date() });
      }
    },

    // -------------------------------------------------------------------------
    // Projects
    // -------------------------------------------------------------------------

    async saveProject(project: StoredProject): Promise<void> {
      projects.set(project.id, project);
      projectsByUserSlug.set(`${project.userId}:${project.slug}`, project.id);
    },

    async getProject(userId: string, slug: string): Promise<StoredProject | null> {
      const id = projectsByUserSlug.get(`${userId}:${slug}`);
      if (!id) return null;
      return projects.get(id) ?? null;
    },

    async getProjectById(projectId: string): Promise<StoredProject | null> {
      return projects.get(projectId) ?? null;
    },

    async listProjects(userId: string): Promise<StoredProject[]> {
      return Array.from(projects.values()).filter((p) => p.userId === userId);
    },

    async deleteProject(userId: string, slug: string): Promise<void> {
      const id = projectsByUserSlug.get(`${userId}:${slug}`);
      if (!id) return;

      // Delete all environments and their secrets
      const envs = Array.from(environments.values()).filter((e) => e.projectId === id);
      for (const env of envs) {
        const envSecrets = Array.from(secrets.values()).filter((s) => s.environmentId === env.id);
        for (const secret of envSecrets) {
          secretByEnvKey.delete(`${env.id}:${secret.key}`);
          secrets.delete(secret.id);
        }
        envByProjectName.delete(`${id}:${env.name}`);
        environments.delete(env.id);
      }

      // Delete team members
      const members = Array.from(teamMembers.values()).filter((m) => m.projectId === id);
      for (const member of members) {
        memberByProjectUser.delete(`${id}:${member.userId}`);
        teamMembers.delete(member.id);
      }

      projectsByUserSlug.delete(`${userId}:${slug}`);
      projects.delete(id);
    },

    // -------------------------------------------------------------------------
    // Environments
    // -------------------------------------------------------------------------

    async saveEnvironment(env: StoredEnvironment): Promise<void> {
      environments.set(env.id, env);
      envByProjectName.set(`${env.projectId}:${env.name}`, env.id);
    },

    async getEnvironment(projectId: string, name: string): Promise<StoredEnvironment | null> {
      const id = envByProjectName.get(`${projectId}:${name}`);
      if (!id) return null;
      return environments.get(id) ?? null;
    },

    async listEnvironments(projectId: string): Promise<StoredEnvironment[]> {
      return Array.from(environments.values()).filter((e) => e.projectId === projectId);
    },

    async deleteEnvironment(projectId: string, name: string): Promise<void> {
      const id = envByProjectName.get(`${projectId}:${name}`);
      if (!id) return;

      // Delete all secrets in this environment
      const envSecrets = Array.from(secrets.values()).filter((s) => s.environmentId === id);
      for (const secret of envSecrets) {
        secretByEnvKey.delete(`${id}:${secret.key}`);
        secrets.delete(secret.id);
      }

      envByProjectName.delete(`${projectId}:${name}`);
      environments.delete(id);
    },

    // -------------------------------------------------------------------------
    // Secrets
    // -------------------------------------------------------------------------

    async saveSecret(secret: StoredSecret): Promise<void> {
      // Check if updating existing
      const existingId = secretByEnvKey.get(`${secret.environmentId}:${secret.key}`);
      if (existingId && existingId !== secret.id) {
        secrets.delete(existingId);
      }

      secrets.set(secret.id, secret);
      secretByEnvKey.set(`${secret.environmentId}:${secret.key}`, secret.id);
    },

    async getSecret(environmentId: string, key: string): Promise<StoredSecret | null> {
      const id = secretByEnvKey.get(`${environmentId}:${key}`);
      if (!id) return null;
      return secrets.get(id) ?? null;
    },

    async listSecrets(environmentId: string): Promise<StoredSecret[]> {
      return Array.from(secrets.values()).filter((s) => s.environmentId === environmentId);
    },

    async deleteSecret(environmentId: string, key: string): Promise<void> {
      const id = secretByEnvKey.get(`${environmentId}:${key}`);
      if (!id) return;
      secretByEnvKey.delete(`${environmentId}:${key}`);
      secrets.delete(id);
    },

    // -------------------------------------------------------------------------
    // Device Tokens
    // -------------------------------------------------------------------------

    async saveDeviceToken(token: StoredDeviceToken): Promise<void> {
      deviceTokens.set(token.id, token);
      tokensByHash.set(token.tokenHash, token.id);
    },

    async getDeviceTokenByHash(tokenHash: string): Promise<StoredDeviceToken | null> {
      const id = tokensByHash.get(tokenHash);
      if (!id) return null;
      return deviceTokens.get(id) ?? null;
    },

    async listDeviceTokens(userId: string): Promise<StoredDeviceToken[]> {
      return Array.from(deviceTokens.values()).filter((t) => t.userId === userId);
    },

    async deleteDeviceToken(id: string): Promise<void> {
      const token = deviceTokens.get(id);
      if (token) {
        tokensByHash.delete(token.tokenHash);
        deviceTokens.delete(id);
      }
    },

    async touchDeviceToken(id: string): Promise<void> {
      const token = deviceTokens.get(id);
      if (token) {
        token.lastUsedAt = new Date();
      }
    },

    // -------------------------------------------------------------------------
    // Team Members
    // -------------------------------------------------------------------------

    async saveTeamMember(member: StoredTeamMember): Promise<void> {
      teamMembers.set(member.id, member);
      memberByProjectUser.set(`${member.projectId}:${member.userId}`, member.id);
    },

    async getTeamMember(projectId: string, userId: string): Promise<StoredTeamMember | null> {
      const id = memberByProjectUser.get(`${projectId}:${userId}`);
      if (!id) return null;
      return teamMembers.get(id) ?? null;
    },

    async listTeamMembers(projectId: string): Promise<StoredTeamMember[]> {
      return Array.from(teamMembers.values()).filter((m) => m.projectId === projectId);
    },

    async deleteTeamMember(projectId: string, userId: string): Promise<void> {
      const id = memberByProjectUser.get(`${projectId}:${userId}`);
      if (!id) return;
      memberByProjectUser.delete(`${projectId}:${userId}`);
      teamMembers.delete(id);
    },
  };
}
