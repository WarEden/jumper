# Jumper Architecture - Backend Agnostic Design

## Overview

Jumper is designed as a **standalone product** with three main components:

1. **@jumper/core** - Pure TypeScript library with all crypto and business logic
2. **@jumper/cli** - Command-line interface for developers
3. **@jumper/web** - Web dashboard (can run standalone or embed anywhere)

The backend is abstracted via **adapters** - swap storage/auth without changing core logic.

```
┌─────────────────────────────────────────────────────────────────────┐
│                           JUMPER                                     │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                      @jumper/core                             │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐   │  │
│  │  │   Crypto    │  │   Vault     │  │   Identity          │   │  │
│  │  │   Engine    │  │   Manager   │  │   Manager           │   │  │
│  │  └─────────────┘  └─────────────┘  └─────────────────────┘   │  │
│  │                                                               │  │
│  │  ┌────────────────────────────────────────────────────────┐  │  │
│  │  │                    Adapter Interface                    │  │  │
│  │  │  StorageAdapter | AuthAdapter | AuditAdapter           │  │  │
│  │  └────────────────────────────────────────────────────────┘  │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                │                                    │
│         ┌──────────────────────┼──────────────────────┐            │
│         │                      │                      │            │
│         ▼                      ▼                      ▼            │
│  ┌─────────────┐       ┌─────────────┐       ┌─────────────┐       │
│  │ @jumper/cli │       │ @jumper/web │       │ db_editor   │       │
│  │             │       │             │       │ plugin      │       │
│  └─────────────┘       └─────────────┘       └─────────────┘       │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Package Structure

```
jumper/
├── packages/
│   ├── core/                    # @jumper/core - Pure logic, no I/O
│   │   ├── src/
│   │   │   ├── crypto/          # Encryption, key derivation
│   │   │   ├── vault/           # Secret management logic
│   │   │   ├── identity/        # Identity & recovery logic
│   │   │   ├── adapters/        # Adapter interfaces
│   │   │   └── index.ts
│   │   └── package.json
│   │
│   ├── cli/                     # @jumper/cli - Command line tool
│   │   ├── src/
│   │   │   ├── commands/        # login, set, get, run, etc.
│   │   │   ├── adapters/        # CLI-specific adapters
│   │   │   └── index.ts
│   │   ├── bin/
│   │   │   └── jumper.js
│   │   └── package.json
│   │
│   ├── web/                     # @jumper/web - React dashboard
│   │   ├── src/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── adapters/        # Web-specific adapters
│   │   │   └── index.ts
│   │   └── package.json
│   │
│   └── adapters/                # Pre-built adapters
│       ├── memory/              # @jumper/adapter-memory (testing)
│       ├── file/                # @jumper/adapter-file (local dev)
│       ├── supabase/            # @jumper/adapter-supabase
│       ├── postgres/            # @jumper/adapter-postgres
│       └── db-editor/           # @jumper/adapter-db-editor (plugin)
│
├── apps/
│   └── web/                     # Standalone web app (Next.js)
│       ├── src/
│       └── package.json
│
└── package.json                 # Monorepo root (pnpm workspaces)
```

---

## @jumper/core

The core package is **pure TypeScript** with zero side effects. All I/O is done through adapters.

### Crypto Engine

```typescript
// packages/core/src/crypto/index.ts

export interface CryptoEngine {
  // Key derivation
  deriveKey(input: string, salt: string): Promise<CryptoKey>;

  // Mnemonic operations
  generateMnemonic(): string;
  mnemonicToSeed(mnemonic: string): Promise<Uint8Array>;

  // Keypair derivation (from seed)
  deriveKeypair(seed: Uint8Array, path?: string): Promise<Keypair>;

  // Symmetric encryption (AES-256-GCM)
  encrypt(plaintext: string, key: CryptoKey): Promise<EncryptedData>;
  decrypt(encrypted: EncryptedData, key: CryptoKey): Promise<string>;

  // Asymmetric operations (for team sharing)
  encryptForRecipient(plaintext: string, recipientPubKey: string): Promise<EncryptedData>;
  decryptWithPrivateKey(encrypted: EncryptedData, privateKey: Uint8Array): Promise<string>;
}

export interface EncryptedData {
  ciphertext: string;  // base64
  iv: string;          // base64
  tag?: string;        // base64 (for GCM)
}

export interface Keypair {
  publicKey: string;   // base58 or hex
  privateKey: Uint8Array;
}
```

### Vault Manager

```typescript
// packages/core/src/vault/index.ts

export interface VaultManager {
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

  // Bulk operations
  exportSecrets(projectSlug: string, env: string): Promise<Record<string, string>>;
  importSecrets(projectSlug: string, env: string, secrets: Record<string, string>): Promise<void>;
}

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

export interface SecretMetadata {
  key: string;
  version: number;
  createdAt: Date;
  updatedAt: Date;
  createdBy?: string;
}
```

### Identity Manager

```typescript
// packages/core/src/identity/index.ts

export interface IdentityManager {
  // Initialization
  initializeIdentity(userId: string, oauthProvider: string, oauthSub: string): Promise<Identity>;
  linkOAuthProvider(userId: string, provider: string, sub: string): Promise<void>;

  // Recovery
  getRecoveryStatus(userId: string): Promise<RecoveryStatus>;
  recoverWithProvider(userId: string, provider: string, sub: string): Promise<Identity>;

  // Key access
  getEncryptionKey(userId: string): Promise<CryptoKey>;
  getPublicKey(userId: string): Promise<string>;
}

export interface Identity {
  userId: string;
  publicKey: string;
  providers: OAuthProvider[];
  createdAt: Date;
}

export interface OAuthProvider {
  name: string;        // 'github' | 'google'
  sub: string;         // OAuth subject ID
  linkedAt: Date;
}

export interface RecoveryStatus {
  hasGithub: boolean;
  hasGoogle: boolean;
  canRecover: boolean; // true if at least one provider linked
}
```

### Adapter Interfaces

```typescript
// packages/core/src/adapters/index.ts

/**
 * StorageAdapter - Abstraction for data persistence
 * Implement this for different backends (file, postgres, supabase, etc.)
 */
export interface StorageAdapter {
  // Identity storage
  saveIdentity(identity: StoredIdentity): Promise<void>;
  getIdentity(userId: string): Promise<StoredIdentity | null>;
  updateIdentity(userId: string, updates: Partial<StoredIdentity>): Promise<void>;

  // Project storage
  saveProject(userId: string, project: StoredProject): Promise<void>;
  getProject(userId: string, slug: string): Promise<StoredProject | null>;
  listProjects(userId: string): Promise<StoredProject[]>;
  deleteProject(userId: string, slug: string): Promise<void>;

  // Environment storage
  saveEnvironment(projectId: string, env: StoredEnvironment): Promise<void>;
  listEnvironments(projectId: string): Promise<StoredEnvironment[]>;
  deleteEnvironment(projectId: string, name: string): Promise<void>;

  // Secret storage (encrypted values)
  saveSecret(environmentId: string, secret: StoredSecret): Promise<void>;
  getSecret(environmentId: string, key: string): Promise<StoredSecret | null>;
  listSecrets(environmentId: string): Promise<StoredSecret[]>;
  deleteSecret(environmentId: string, key: string): Promise<void>;

  // Device tokens
  saveDeviceToken(token: StoredDeviceToken): Promise<void>;
  getDeviceToken(tokenHash: string): Promise<StoredDeviceToken | null>;
  deleteDeviceToken(id: string): Promise<void>;
  listDeviceTokens(userId: string): Promise<StoredDeviceToken[]>;
}

export interface StoredIdentity {
  userId: string;
  publicKey: string;
  encryptedBlobs: Record<string, EncryptedData>; // keyed by provider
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
  encrypted: EncryptedData;
  version: number;
  createdBy?: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface StoredDeviceToken {
  id: string;
  userId: string;
  tokenHash: string;
  tokenPrefix: string;  // For display: "jp_abc1..."
  deviceName: string;
  projectId?: string;   // Scope to project (null = all)
  environment?: string; // Scope to env (null = all)
  lastUsedAt?: Date;
  expiresAt?: Date;
  createdAt: Date;
}

/**
 * AuthAdapter - Abstraction for authentication
 * Implement this to integrate with different auth systems
 */
export interface AuthAdapter {
  // Get current user from request/context
  getCurrentUser(): Promise<AuthUser | null>;

  // OAuth operations
  getOAuthUrl(provider: string, state: string): string;
  handleOAuthCallback(provider: string, code: string): Promise<OAuthResult>;

  // Session management
  createSession(userId: string): Promise<SessionToken>;
  validateSession(token: string): Promise<AuthUser | null>;
  revokeSession(token: string): Promise<void>;
}

export interface AuthUser {
  id: string;
  email: string;
  name?: string;
  avatar?: string;
}

export interface OAuthResult {
  provider: string;
  sub: string;          // Provider's user ID
  email: string;
  name?: string;
  accessToken: string;  // For API calls if needed
}

export interface SessionToken {
  accessToken: string;
  refreshToken?: string;
  expiresAt: Date;
}

/**
 * AuditAdapter - Abstraction for audit logging
 * Optional - implement for compliance requirements
 */
export interface AuditAdapter {
  log(entry: AuditEntry): Promise<void>;
  query(filter: AuditFilter): Promise<AuditEntry[]>;
}

export interface AuditEntry {
  timestamp: Date;
  userId: string;
  action: 'create' | 'read' | 'update' | 'delete' | 'login' | 'logout';
  resource: 'secret' | 'project' | 'environment' | 'identity' | 'device';
  resourceId?: string;
  metadata?: Record<string, any>;
  ipAddress?: string;
  userAgent?: string;
}

export interface AuditFilter {
  userId?: string;
  projectId?: string;
  action?: string;
  since?: Date;
  until?: Date;
  limit?: number;
}
```

### Jumper Class (Main Entry Point)

```typescript
// packages/core/src/index.ts

export class Jumper {
  private crypto: CryptoEngine;
  private storage: StorageAdapter;
  private auth: AuthAdapter;
  private audit?: AuditAdapter;

  constructor(config: JumperConfig) {
    this.crypto = config.crypto ?? new DefaultCryptoEngine();
    this.storage = config.storage;
    this.auth = config.auth;
    this.audit = config.audit;
  }

  // Factory for common setups
  static withMemoryStorage(): Jumper { /* ... */ }
  static withFileStorage(path: string): Jumper { /* ... */ }
  static withSupabase(url: string, key: string): Jumper { /* ... */ }

  // Core operations
  get vault(): VaultManager { /* ... */ }
  get identity(): IdentityManager { /* ... */ }

  // Convenience methods
  async setSecret(project: string, env: string, key: string, value: string): Promise<void>;
  async getSecret(project: string, env: string, key: string): Promise<string | null>;
  async exportEnv(project: string, env: string): Promise<Record<string, string>>;
}

export interface JumperConfig {
  storage: StorageAdapter;
  auth: AuthAdapter;
  crypto?: CryptoEngine;
  audit?: AuditAdapter;
  serverSecret?: string;  // For key derivation salt
}
```

---

## @jumper/cli

The CLI uses core with file-based adapters for local state and HTTP for remote operations.

```typescript
// packages/cli/src/index.ts

import { Jumper } from '@jumper/core';
import { FileStorageAdapter } from './adapters/file';
import { CLIAuthAdapter } from './adapters/auth';

const jumper = new Jumper({
  storage: new FileStorageAdapter('~/.jumper'),
  auth: new CLIAuthAdapter({
    apiUrl: 'https://api.jumper.dev',  // or mock server
    credentialsPath: '~/.jumper/credentials'
  })
});
```

### CLI Commands

```
jumper login              # OAuth via browser
jumper logout             # Revoke device token
jumper whoami             # Show current user

jumper init               # Create jumper.json in current dir
jumper projects           # List projects
jumper projects:create    # Create new project

jumper env                # Show current environment
jumper env <name>         # Switch environment
jumper env:create <name>  # Create environment

jumper set <KEY> [value]  # Set secret (prompts if no value)
jumper get <KEY>          # Get secret value
jumper list               # List secret keys
jumper delete <KEY>       # Delete secret
jumper import <file>      # Import from .env file
jumper export             # Export to stdout

jumper run -- <command>   # Inject secrets and run command
jumper run -e prod -- cmd # Run with specific environment
```

---

## @jumper/web

React components that can be embedded or run standalone.

```typescript
// packages/web/src/index.ts

export { JumperProvider } from './providers/JumperProvider';
export { SecretsTable } from './components/SecretsTable';
export { EnvironmentSwitcher } from './components/EnvironmentSwitcher';
export { ProjectSelector } from './components/ProjectSelector';
export { SecretEditor } from './components/SecretEditor';
export { TeamManager } from './components/TeamManager';

// Full page components
export { SecretsPage } from './pages/SecretsPage';
export { ProjectsPage } from './pages/ProjectsPage';
export { SettingsPage } from './pages/SettingsPage';
```

### Usage in db_editor (future plugin)

```typescript
import { JumperProvider, SecretsPage } from '@jumper/web';
import { DbEditorStorageAdapter, DbEditorAuthAdapter } from '@jumper/adapter-db-editor';

function JumperPlugin() {
  return (
    <JumperProvider
      storage={new DbEditorStorageAdapter()}
      auth={new DbEditorAuthAdapter()}
    >
      <SecretsPage />
    </JumperProvider>
  );
}
```

---

## Adapters

### Memory Adapter (Testing)

```typescript
// packages/adapters/memory/src/index.ts

export class MemoryStorageAdapter implements StorageAdapter {
  private identities = new Map<string, StoredIdentity>();
  private projects = new Map<string, StoredProject>();
  private environments = new Map<string, StoredEnvironment>();
  private secrets = new Map<string, StoredSecret>();
  private tokens = new Map<string, StoredDeviceToken>();

  // ... implement all methods with in-memory storage
}
```

### File Adapter (Local Dev / CLI)

```typescript
// packages/adapters/file/src/index.ts

export class FileStorageAdapter implements StorageAdapter {
  constructor(private basePath: string) {}

  // Stores data as JSON files:
  // ~/.jumper/
  //   identity.json
  //   projects/
  //     my-app.json
  //   secrets/
  //     my-app/
  //       development.json
  //       production.json
}
```

### Mock Auth Adapter (Testing without real OAuth)

```typescript
// packages/adapters/memory/src/auth.ts

export class MockAuthAdapter implements AuthAdapter {
  private users = new Map<string, AuthUser>();
  private sessions = new Map<string, string>(); // token -> userId

  // Simulates OAuth without real providers
  async mockLogin(email: string): Promise<SessionToken> {
    const user = { id: crypto.randomUUID(), email, name: email.split('@')[0] };
    this.users.set(user.id, user);
    const token = crypto.randomUUID();
    this.sessions.set(token, user.id);
    return { accessToken: token, expiresAt: new Date(Date.now() + 86400000) };
  }

  async getCurrentUser(): Promise<AuthUser | null> {
    // Read from context/request
  }
}
```

---

## Development Plan

### Phase 1: Core Library
1. Implement CryptoEngine with Web Crypto API
2. Implement VaultManager with in-memory adapter
3. Implement IdentityManager
4. Write comprehensive tests

### Phase 2: CLI
1. Basic commands (login mock, set, get, list)
2. File adapter for local storage
3. `jumper run` command with env injection
4. jumper.json config file support

### Phase 3: Web Dashboard
1. React components for secrets management
2. JumperProvider context
3. Standalone Next.js app with mock auth

### Phase 4: Real Backend (Optional)
1. Implement postgres/supabase adapter
2. Real OAuth integration
3. Deploy API server
4. Connect CLI and web to real backend

### Phase 5: db_editor Plugin
1. Create @jumper/adapter-db-editor
2. Integrate with db_editor plugin system
3. Code generation hooks for secret injection

---

## Testing Strategy

### Unit Tests (Core)
- Crypto operations (encrypt/decrypt, key derivation)
- Vault operations with mock storage
- Identity operations with mock auth

### Integration Tests (CLI)
- Full command flows with file adapter
- `jumper run` with mock secrets

### E2E Tests (Web + API)
- User flows with mock backend
- OAuth simulation

---

## Mock Backend for Development

For testing without a real backend, we provide a simple Express server:

```typescript
// apps/mock-server/src/index.ts

import express from 'express';
import { Jumper } from '@jumper/core';
import { MemoryStorageAdapter } from '@jumper/adapter-memory';

const app = express();
const storage = new MemoryStorageAdapter();

// Seed some test data
storage.saveProject('user-1', {
  id: 'proj-1',
  userId: 'user-1',
  slug: 'my-app',
  name: 'My App',
  createdAt: new Date(),
  updatedAt: new Date()
});

// REST API endpoints
app.post('/auth/mock-login', (req, res) => { /* ... */ });
app.get('/projects', (req, res) => { /* ... */ });
app.post('/projects/:slug/environments/:env/secrets', (req, res) => { /* ... */ });
// ... etc

app.listen(3333, () => console.log('Mock Jumper API on http://localhost:3333'));
```

---

## Environment Variables

```bash
# Core (for key derivation)
JUMPER_SERVER_SECRET=your-32-char-secret

# CLI
JUMPER_API_URL=http://localhost:3333  # or https://api.jumper.dev
JUMPER_TOKEN=jp_xxx                   # Device token (set by `jumper login`)

# Web
NEXT_PUBLIC_JUMPER_API_URL=http://localhost:3333
```

---

## Summary

This architecture allows:

1. **CLI works standalone** - File adapter for local secrets, no server needed
2. **Web works standalone** - Can run with mock server or real backend
3. **Easy testing** - Memory adapter for unit tests, mock server for integration
4. **Backend agnostic** - Swap adapters without changing core logic
5. **db_editor integration** - Just another adapter implementation
6. **Future flexibility** - Add Supabase, Firebase, or any backend later
