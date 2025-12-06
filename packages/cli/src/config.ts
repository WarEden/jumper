/**
 * CLI Configuration
 *
 * Handles loading/saving CLI config from:
 * - ~/.jumper/config.json (global)
 * - ./jumper.json (project-level)
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

// ============================================================================
// Types
// ============================================================================

export interface GlobalConfig {
  /** API URL for Jumper backend */
  apiUrl: string;
  /** Current device token (set after login) */
  deviceToken?: string;
  /** Current user ID */
  userId?: string;
  /** Current user email */
  userEmail?: string;
}

export interface ProjectConfig {
  /** Project slug */
  project: string;
  /** Default environment */
  defaultEnvironment: string;
}

// ============================================================================
// Paths
// ============================================================================

export function getJumperDir(): string {
  return path.join(os.homedir(), '.jumper');
}

export function getGlobalConfigPath(): string {
  return path.join(getJumperDir(), 'config.json');
}

export function getCredentialsPath(): string {
  return path.join(getJumperDir(), 'credentials.json');
}

export function getProjectConfigPath(): string {
  return path.join(process.cwd(), 'jumper.json');
}

// ============================================================================
// Global Config
// ============================================================================

const DEFAULT_GLOBAL_CONFIG: GlobalConfig = {
  apiUrl: process.env.JUMPER_API_URL || 'http://localhost:3333',
};

export function loadGlobalConfig(): GlobalConfig {
  const configPath = getGlobalConfigPath();

  try {
    if (fs.existsSync(configPath)) {
      const content = fs.readFileSync(configPath, 'utf-8');
      return { ...DEFAULT_GLOBAL_CONFIG, ...JSON.parse(content) };
    }
  } catch {
    // Ignore errors, use defaults
  }

  return DEFAULT_GLOBAL_CONFIG;
}

export function saveGlobalConfig(config: GlobalConfig): void {
  const jumperDir = getJumperDir();
  const configPath = getGlobalConfigPath();

  // Ensure directory exists
  if (!fs.existsSync(jumperDir)) {
    fs.mkdirSync(jumperDir, { recursive: true, mode: 0o700 });
  }

  fs.writeFileSync(configPath, JSON.stringify(config, null, 2), {
    mode: 0o600, // Only owner can read/write
  });
}

export function updateGlobalConfig(updates: Partial<GlobalConfig>): GlobalConfig {
  const config = loadGlobalConfig();
  const updated = { ...config, ...updates };
  saveGlobalConfig(updated);
  return updated;
}

// ============================================================================
// Project Config
// ============================================================================

export function loadProjectConfig(): ProjectConfig | null {
  const configPath = getProjectConfigPath();

  try {
    if (fs.existsSync(configPath)) {
      const content = fs.readFileSync(configPath, 'utf-8');
      return JSON.parse(content);
    }
  } catch {
    // Ignore errors
  }

  return null;
}

export function saveProjectConfig(config: ProjectConfig): void {
  const configPath = getProjectConfigPath();
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2));
}

export function initProjectConfig(project: string, defaultEnvironment = 'development'): ProjectConfig {
  const config: ProjectConfig = {
    project,
    defaultEnvironment,
  };
  saveProjectConfig(config);
  return config;
}

// ============================================================================
// Credentials (device token storage)
// ============================================================================

export interface Credentials {
  deviceToken: string;
  userId: string;
  userEmail: string;
  expiresAt?: string;
}

export function loadCredentials(): Credentials | null {
  const credPath = getCredentialsPath();

  try {
    if (fs.existsSync(credPath)) {
      const content = fs.readFileSync(credPath, 'utf-8');
      return JSON.parse(content);
    }
  } catch {
    // Ignore errors
  }

  return null;
}

export function saveCredentials(creds: Credentials): void {
  const jumperDir = getJumperDir();
  const credPath = getCredentialsPath();

  // Ensure directory exists
  if (!fs.existsSync(jumperDir)) {
    fs.mkdirSync(jumperDir, { recursive: true, mode: 0o700 });
  }

  fs.writeFileSync(credPath, JSON.stringify(creds, null, 2), {
    mode: 0o600, // Only owner can read/write
  });
}

export function clearCredentials(): void {
  const credPath = getCredentialsPath();

  try {
    if (fs.existsSync(credPath)) {
      fs.unlinkSync(credPath);
    }
  } catch {
    // Ignore errors
  }
}

// ============================================================================
// Environment Variables
// ============================================================================

export function getEnvConfig(): { apiUrl?: string; token?: string; project?: string; env?: string } {
  return {
    apiUrl: process.env.JUMPER_API_URL,
    token: process.env.JUMPER_TOKEN,
    project: process.env.JUMPER_PROJECT,
    env: process.env.JUMPER_ENV,
  };
}
