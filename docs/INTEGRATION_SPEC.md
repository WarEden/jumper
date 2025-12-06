# Jumper Integration Specification

> Documentation for implementing Jumper secrets management backend using db_editor (Business Logic Builder)

---

## 1. Project Overview

### What is Jumper?

Jumper is a secrets management service targeting vibe coders and small teams (2-5 people). It provides:

- **OAuth-based identity**: GitHub/Google login derives encryption keys
- **Encrypted secret storage**: Secrets encrypted with user-derived keys
- **CLI-first workflow**: `npx jumper run -- npm start` injects secrets
- **Flat pricing**: $19.99/mo for unlimited secrets, environments, team members
- **7-day free trial**: No credit card required

### What is db_editor?

db_editor (Business Logic Builder) is a visual backend development platform that:

- Generates production-ready C# ASP.NET Core applications
- Has existing OAuth (GitHub, Google), JWT auth, PostgreSQL, Redis
- Runs on Node.js/TypeScript backend + Next.js frontend
- Already uses Doppler for secrets (to be replaced by Jumper)

### Goal

Build Jumper's backend using db_editor's existing infrastructure, then migrate db_editor itself to use Jumper (dogfooding).

---

## 2. Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                         JUMPER SYSTEM                           │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐     ┌──────────────┐     ┌──────────────┐    │
│  │  CLI         │     │  Web         │     │  CI/CD       │    │
│  │  (npx jumper)│     │  Dashboard   │     │  Integrations│    │
│  └──────┬───────┘     └──────┬───────┘     └──────┬───────┘    │
│         │                    │                    │             │
│         └────────────────────┼────────────────────┘             │
│                              │                                  │
│                              ▼                                  │
│                    ┌──────────────────┐                         │
│                    │  Jumper API      │                         │
│                    │  (Node.js/TS)    │                         │
│                    └────────┬─────────┘                         │
│                             │                                   │
│         ┌───────────────────┼───────────────────┐               │
│         │                   │                   │               │
│         ▼                   ▼                   ▼               │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐         │
│  │ PostgreSQL  │    │ Redis       │    │ Crypto      │         │
│  │ - users     │    │ - sessions  │    │ - WASM/     │         │
│  │ - secrets   │    │ - cache     │    │   native    │         │
│  │ - audit     │    │             │    │             │         │
│  └─────────────┘    └─────────────┘    └─────────────┘         │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## 3. Core Concepts

### 3.1 Identity Model

```
OAuth Login → sub (unique user ID) + server_secret
                         │
                         ▼
                   HKDF derivation
                         │
                         ▼
                 Encryption Key (AES-256)
                         │
                         ▼
        ┌────────────────┴────────────────┐
        │                                 │
        ▼                                 ▼
  Encrypt mnemonic               Decrypt mnemonic
  (first login)                  (subsequent logins)
        │                                 │
        ▼                                 ▼
  Store encrypted blob           Retrieve & decrypt
  in database                    from database
```

**Key Principle**: OAuth acts as a "password" to encrypt/decrypt the user's mnemonic. The mnemonic is generated once with random entropy and stored encrypted.

### 3.2 Recovery Model

Users must register with 2 OAuth providers (e.g., GitHub + Google). Either can recover the account:

```
Registration:
  GitHub sub + server_secret → encryption_key_1 → encrypt(mnemonic) → blob_1
  Google sub + server_secret → encryption_key_2 → encrypt(mnemonic) → blob_2

Recovery (lost GitHub):
  Google sub + server_secret → encryption_key_2 → decrypt(blob_2) → mnemonic
```

### 3.3 Secret Storage Model

```
User creates secret "DATABASE_URL":
  1. Secret value encrypted with user's derived key
  2. Stored as: { name, encrypted_value, environment, project_id }
  3. Access requires: valid OAuth session → derive key → decrypt

Team member access:
  1. Admin grants access to team member's public key
  2. Secret re-encrypted for team member's key
  3. Each user has their own encrypted copy
```

---

## 4. Database Schema

### 4.1 New Tables for Jumper

```sql
-- Core identity table (extends existing users table)
CREATE TABLE jumper_identities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,

  -- Encrypted mnemonic blobs (one per OAuth provider)
  github_encrypted_blob TEXT,
  google_encrypted_blob TEXT,

  -- Public key derived from mnemonic (for team sharing)
  public_key TEXT NOT NULL,

  -- Metadata
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(user_id)
);

-- Projects/Workspaces
CREATE TABLE jumper_projects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID REFERENCES users(id) ON DELETE CASCADE,
  name VARCHAR(255) NOT NULL,
  slug VARCHAR(255) NOT NULL,
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(owner_id, slug)
);

-- Environments (dev, staging, prod)
CREATE TABLE jumper_environments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id UUID REFERENCES jumper_projects(id) ON DELETE CASCADE,
  name VARCHAR(100) NOT NULL, -- 'development', 'staging', 'production'
  created_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(project_id, name)
);

-- Encrypted secrets
CREATE TABLE jumper_secrets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  environment_id UUID REFERENCES jumper_environments(id) ON DELETE CASCADE,

  name VARCHAR(255) NOT NULL,           -- e.g., "DATABASE_URL"
  encrypted_value TEXT NOT NULL,        -- AES-256-GCM encrypted
  iv TEXT NOT NULL,                     -- Initialization vector

  -- Metadata
  version INT DEFAULT 1,
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(environment_id, name)
);

-- Team member access (re-encrypted secrets per member)
CREATE TABLE jumper_secret_access (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  secret_id UUID REFERENCES jumper_secrets(id) ON DELETE CASCADE,
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,

  -- Secret re-encrypted for this user's public key
  encrypted_value TEXT NOT NULL,
  iv TEXT NOT NULL,

  -- Permissions
  can_read BOOLEAN DEFAULT TRUE,
  can_write BOOLEAN DEFAULT FALSE,
  can_delete BOOLEAN DEFAULT FALSE,

  granted_by UUID REFERENCES users(id),
  granted_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(secret_id, user_id)
);

-- Team membership
CREATE TABLE jumper_team_members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id UUID REFERENCES jumper_projects(id) ON DELETE CASCADE,
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,

  role VARCHAR(50) DEFAULT 'member', -- 'owner', 'admin', 'member'

  invited_by UUID REFERENCES users(id),
  invited_at TIMESTAMP DEFAULT NOW(),
  accepted_at TIMESTAMP,

  UNIQUE(project_id, user_id)
);

-- Audit log
CREATE TABLE jumper_audit_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

  user_id UUID REFERENCES users(id),
  project_id UUID REFERENCES jumper_projects(id),
  environment_id UUID REFERENCES jumper_environments(id),
  secret_id UUID REFERENCES jumper_secrets(id),

  action VARCHAR(50) NOT NULL, -- 'create', 'read', 'update', 'delete', 'grant', 'revoke'
  details JSONB,

  ip_address VARCHAR(45),
  user_agent TEXT,

  created_at TIMESTAMP DEFAULT NOW()
);

-- Device tokens (for CLI)
CREATE TABLE jumper_device_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,

  token_hash TEXT NOT NULL,        -- bcrypt hash of token
  device_name VARCHAR(255),

  -- Scoping
  project_id UUID REFERENCES jumper_projects(id), -- NULL = all projects
  environment VARCHAR(100),                        -- NULL = all environments

  last_used_at TIMESTAMP,
  expires_at TIMESTAMP,
  created_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(token_hash)
);

-- Subscriptions (for billing)
CREATE TABLE jumper_subscriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,

  status VARCHAR(50) DEFAULT 'trial', -- 'trial', 'active', 'cancelled', 'expired'
  plan VARCHAR(50) DEFAULT 'pro',     -- 'pro', 'enterprise'

  trial_ends_at TIMESTAMP,
  current_period_start TIMESTAMP,
  current_period_end TIMESTAMP,

  stripe_customer_id VARCHAR(255),
  stripe_subscription_id VARCHAR(255),

  created_at TIMESTAMP DEFAULT NOW(),
  updated_at TIMESTAMP DEFAULT NOW(),

  UNIQUE(user_id)
);

-- Indexes for performance
CREATE INDEX idx_jumper_secrets_env ON jumper_secrets(environment_id);
CREATE INDEX idx_jumper_audit_user ON jumper_audit_log(user_id);
CREATE INDEX idx_jumper_audit_project ON jumper_audit_log(project_id);
CREATE INDEX idx_jumper_audit_created ON jumper_audit_log(created_at);
CREATE INDEX idx_jumper_device_tokens_user ON jumper_device_tokens(user_id);
```

---

## 5. API Specification

### 5.1 Authentication Endpoints

```
# OAuth Flow (reuse existing from db_editor)
POST   /auth/oauth/:provider        # Start OAuth (github, google)
GET    /auth/callback/:provider     # OAuth callback
POST   /auth/refresh                # Refresh access token
POST   /auth/logout                 # Revoke session
GET    /auth/me                     # Get current user + identity status

# Jumper Identity
POST   /identity/initialize         # Create identity after first OAuth
POST   /identity/link/:provider     # Link second OAuth for recovery
GET    /identity/status             # Check identity + recovery status
POST   /identity/recover            # Recover with alternate provider
```

### 5.2 Project & Environment Endpoints

```
# Projects
POST   /projects                    # Create project
GET    /projects                    # List user's projects
GET    /projects/:slug              # Get project by slug
PATCH  /projects/:slug              # Update project
DELETE /projects/:slug              # Delete project

# Environments
POST   /projects/:slug/environments              # Create environment
GET    /projects/:slug/environments              # List environments
DELETE /projects/:slug/environments/:name        # Delete environment
```

### 5.3 Secrets Endpoints

```
# Secrets CRUD
POST   /projects/:slug/environments/:env/secrets           # Create secret
GET    /projects/:slug/environments/:env/secrets           # List secrets (names only)
GET    /projects/:slug/environments/:env/secrets/:name     # Get secret value
PUT    /projects/:slug/environments/:env/secrets/:name     # Update secret
DELETE /projects/:slug/environments/:env/secrets/:name     # Delete secret

# Bulk operations
POST   /projects/:slug/environments/:env/secrets/bulk      # Create/update multiple
GET    /projects/:slug/environments/:env/secrets/export    # Export all (for CLI)

# Copy between environments
POST   /projects/:slug/environments/:env/secrets/copy-from/:source_env
```

### 5.4 Team Endpoints

```
# Team management
POST   /projects/:slug/team/invite          # Invite member (by email or GitHub username)
GET    /projects/:slug/team                 # List team members
PATCH  /projects/:slug/team/:user_id        # Update member role
DELETE /projects/:slug/team/:user_id        # Remove member

# Access grants
POST   /projects/:slug/team/:user_id/grant  # Grant access to secrets
DELETE /projects/:slug/team/:user_id/grant  # Revoke access
```

### 5.5 Device Token Endpoints (for CLI)

```
POST   /devices/authorize           # Create device token (returns token once)
GET    /devices                     # List authorized devices
DELETE /devices/:id                 # Revoke device
```

### 5.6 Audit Endpoints

```
GET    /projects/:slug/audit                # Project audit log
GET    /projects/:slug/environments/:env/audit  # Environment audit log
```

### 5.7 Billing Endpoints

```
GET    /billing/status              # Subscription status
POST   /billing/checkout            # Create Stripe checkout session
POST   /billing/portal              # Create Stripe portal session
POST   /billing/webhook             # Stripe webhook handler
```

---

## 6. Crypto Service Specification

### 6.1 Key Derivation

```typescript
interface CryptoService {
  // Derive encryption key from OAuth identity
  deriveEncryptionKey(
    oauthSub: string,        // e.g., "github|12345"
    serverSecret: string      // Server-side secret (env var)
  ): Promise<Buffer>;         // 32-byte AES-256 key

  // Generate new mnemonic with random entropy
  generateMnemonic(): Promise<string>;  // 24-word BIP39 mnemonic

  // Derive root keypair from mnemonic
  deriveKeypair(
    mnemonic: string,
    path?: string             // HD derivation path
  ): Promise<{ publicKey: string; privateKey: Buffer }>;

  // Encrypt mnemonic for storage
  encryptMnemonic(
    mnemonic: string,
    encryptionKey: Buffer
  ): Promise<{ iv: string; ciphertext: string }>;

  // Decrypt mnemonic from storage
  decryptMnemonic(
    iv: string,
    ciphertext: string,
    encryptionKey: Buffer
  ): Promise<string>;

  // Encrypt secret value
  encryptSecret(
    value: string,
    encryptionKey: Buffer
  ): Promise<{ iv: string; ciphertext: string }>;

  // Decrypt secret value
  decryptSecret(
    iv: string,
    ciphertext: string,
    encryptionKey: Buffer
  ): Promise<string>;

  // Re-encrypt secret for team member (using their public key)
  reencryptForRecipient(
    secretValue: string,
    recipientPublicKey: string,
    senderPrivateKey: Buffer
  ): Promise<{ iv: string; ciphertext: string }>;
}
```

### 6.2 Implementation Notes

- Use existing C/C++ Solana/Ethereum wallet derivation code compiled to WASM
- Key derivation: HKDF-SHA256
- Encryption: AES-256-GCM (authenticated encryption)
- Mnemonic: BIP39 standard (24 words)
- HD derivation: BIP44 compatible paths

---

## 7. CLI Specification

### 7.1 Commands

```bash
# Authentication
npx jumper login                    # OAuth login via browser
npx jumper logout                   # Revoke current device
npx jumper whoami                   # Show current identity

# Project management
npx jumper init                     # Initialize project (creates jumper.json)
npx jumper projects                 # List projects
npx jumper switch <project>         # Switch active project

# Secrets management
npx jumper set <KEY> <value>        # Set secret
npx jumper set <KEY>                # Set secret (prompts for value)
npx jumper get <KEY>                # Get secret value
npx jumper list                     # List all secret names
npx jumper delete <KEY>             # Delete secret
npx jumper import .env              # Import from .env file
npx jumper export                   # Export to stdout

# Environment management
npx jumper env                      # Show current environment
npx jumper env <name>               # Switch environment
npx jumper env:create <name>        # Create environment
npx jumper env:copy <from> <to>     # Copy secrets between environments

# Run with secrets
npx jumper run -- <command>         # Inject secrets and run command
npx jumper run --env prod -- <cmd>  # Run with specific environment

# Team (optional)
npx jumper team:invite <email>      # Invite team member
npx jumper team                     # List team members
```

### 7.2 Config File (jumper.json)

```json
{
  "project": "my-app",
  "defaultEnvironment": "development"
}
```

### 7.3 Authentication Flow

```
1. User runs: npx jumper login
2. CLI generates device keypair locally
3. CLI opens browser: https://jumper.dev/authorize?pubkey=xxx&device=MacBook
4. User authenticates with GitHub/Google
5. Server creates device token, shows confirmation
6. CLI polls for token or receives via localhost callback
7. Token stored in ~/.jumper/credentials
```

---

## 8. CI/CD Integration

### 8.1 Vercel Integration

```typescript
// Sync secrets to Vercel
POST /integrations/vercel/sync
{
  "project_slug": "my-app",
  "environment": "production",
  "vercel_project_id": "prj_xxx",
  "vercel_token": "xxx"  // User provides, stored encrypted
}
```

### 8.2 GitHub Actions

```yaml
# .github/workflows/deploy.yml
- name: Install Jumper
  run: npm install -g @jumper/cli

- name: Inject secrets
  run: jumper run --env production -- npm run build
  env:
    JUMPER_TOKEN: ${{ secrets.JUMPER_TOKEN }}
```

### 8.3 Generic CI Token

```bash
# Generate CI token (scoped to project + environment)
npx jumper devices:create --name "GitHub Actions" --project my-app --env production

# Use in CI
JUMPER_TOKEN=xxx npx jumper run -- npm run build
```

---

## 9. Implementation Phases

### Phase 1: Core Backend (Week 1-2)

1. Database schema migration
2. Crypto service (WASM integration)
3. Identity endpoints (initialize, link, recover)
4. Basic secrets CRUD
5. Device token auth

### Phase 2: CLI (Week 2-3)

1. Login flow with browser OAuth
2. Secrets management commands
3. `jumper run` command
4. Config file handling

### Phase 3: Dashboard (Week 3-4)

1. Projects list page
2. Secrets management UI
3. Environment switcher
4. Team management

### Phase 4: Integrations (Week 4-5)

1. Vercel sync
2. GitHub Actions support
3. Generic CI documentation

### Phase 5: Billing (Week 5-6)

1. Stripe integration
2. Trial management
3. Subscription lifecycle

### Phase 6: Migration (Week 6+)

1. Migrate db_editor from Doppler to Jumper
2. Documentation
3. Public launch

---

## 10. Security Considerations

### 10.1 Server-Side

- `SERVER_SECRET` must be stored in HSM or at minimum: not in repo, rotatable
- All secrets encrypted at rest (AES-256-GCM)
- Audit log all secret access
- Rate limit auth endpoints
- CSRF protection on all mutations

### 10.2 Client-Side

- Device tokens stored in OS keychain where possible
- Tokens scoped to specific projects/environments
- Token expiration with refresh

### 10.3 Threat Model

| Threat | Mitigation |
|--------|------------|
| Database breach | All secrets encrypted with user-derived keys |
| Server compromise | Attacker needs user's OAuth session to decrypt |
| OAuth provider breach | User has second OAuth provider for recovery |
| Device theft | Device tokens can be revoked, require re-auth |
| MITM | TLS everywhere, certificate pinning in CLI |

---

## 11. Files to Create/Modify in db_editor

### New Files

```
orchestrator/src/
├── services/
│   └── jumper/
│       ├── crypto.ts           # Crypto service (WASM wrapper)
│       ├── identity.ts         # Identity management
│       ├── secrets.ts          # Secrets CRUD
│       └── billing.ts          # Stripe integration
├── routes/
│   └── jumper/
│       ├── identity.ts         # /identity/* endpoints
│       ├── projects.ts         # /projects/* endpoints
│       ├── secrets.ts          # Secrets endpoints
│       ├── team.ts             # Team endpoints
│       ├── devices.ts          # Device token endpoints
│       └── billing.ts          # Billing endpoints
└── wasm/
    └── crypto.wasm             # Compiled C/C++ crypto

studio/src/app/
├── jumper/
│   ├── page.tsx                # Jumper dashboard home
│   ├── projects/
│   │   ├── page.tsx            # Projects list
│   │   └── [slug]/
│   │       ├── page.tsx        # Project overview
│   │       ├── secrets/
│   │       │   └── page.tsx    # Secrets management
│   │       ├── team/
│   │       │   └── page.tsx    # Team management
│   │       └── settings/
│   │           └── page.tsx    # Project settings
│   └── billing/
│       └── page.tsx            # Billing page

packages/
└── jumper-cli/                 # Separate npm package
    ├── package.json
    ├── src/
    │   ├── index.ts            # CLI entry point
    │   ├── commands/
    │   │   ├── login.ts
    │   │   ├── secrets.ts
    │   │   ├── run.ts
    │   │   └── ...
    │   ├── api.ts              # API client
    │   └── auth.ts             # Token management
    └── tsconfig.json
```

### Modified Files

```
orchestrator/
├── src/
│   ├── index.ts                # Add jumper routes
│   └── database/
│       └── schema.sql          # Add jumper tables
└── package.json                # Add WASM dependencies

studio/
├── src/
│   ├── app/
│   │   └── layout.tsx          # Add jumper nav
│   └── lib/
│       └── api.ts              # Add jumper API methods
└── package.json
```

---

## 12. Environment Variables

### Required for Jumper

```bash
# Crypto
JUMPER_SERVER_SECRET=           # 32+ chars, used in HKDF derivation

# OAuth (reuse existing)
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=

# Stripe
STRIPE_SECRET_KEY=
STRIPE_WEBHOOK_SECRET=
STRIPE_PRICE_ID=                # $19.99/mo price ID

# Database (reuse existing)
DATABASE_URL=
REDIS_URL=
```

---

## 13. Pricing Logic

```typescript
const TRIAL_DAYS = 7;
const MONTHLY_PRICE_CENTS = 1999; // $19.99

interface Subscription {
  status: 'trial' | 'active' | 'cancelled' | 'expired';
  trialEndsAt?: Date;
  currentPeriodEnd?: Date;
}

function canAccessSecrets(subscription: Subscription): boolean {
  if (subscription.status === 'trial') {
    return new Date() < subscription.trialEndsAt;
  }
  if (subscription.status === 'active') {
    return new Date() < subscription.currentPeriodEnd;
  }
  return false;
}
```

---

## 14. Success Criteria

1. User can sign up with GitHub, add secrets, run app with `npx jumper run`
2. User can add second OAuth provider for recovery
3. User can invite team members who can access shared secrets
4. User can deploy to Vercel with automatic secret sync
5. Billing works: trial → paid → cancelled flows
6. db_editor itself runs on Jumper (not Doppler)

---

## Appendix A: Existing db_editor Code to Reuse

| Component | Location | Reuse For |
|-----------|----------|-----------|
| OAuth flow | `orchestrator/src/routes/auth.ts` | Jumper auth |
| JWT tokens | `orchestrator/src/services/auth.ts` | Session management |
| Encryption | `orchestrator/src/services/auth.ts` (encryptToken/decryptToken) | Extend for secrets |
| PostgreSQL | `orchestrator/src/database/db.ts` | Same connection pool |
| User model | `orchestrator/src/database/schema.sql` | Extend for identity |

---

## Appendix B: C/C++ Crypto Integration

User will provide Solana/Ethereum wallet derivation code. Integration options:

1. **WASM (recommended)**: Compile with Emscripten, load in Node.js
2. **Native addon**: Use node-addon-api (N-API)
3. **Subprocess**: Call compiled binary (least preferred)

Expected functions from C/C++ code:

```c
// Generate 24-word mnemonic from entropy
char* generate_mnemonic(uint8_t* entropy, size_t entropy_len);

// Derive keypair from mnemonic + path
keypair_t derive_keypair(const char* mnemonic, const char* path);

// HKDF key derivation
uint8_t* hkdf_derive(const char* input, const char* salt, size_t output_len);
```
