# Jumper Implementation Guide

> Quick reference for implementing Jumper on top of db_editor

---

## TL;DR

Build a secrets manager where:
- Users login with GitHub/Google (OAuth)
- OAuth identity encrypts their secrets
- $19.99/mo flat, 7-day free trial
- CLI: `npx jumper run -- npm start`
- Target: vibe coders, small teams (2-5 people)

---

## What Already Exists in db_editor

| Need | db_editor Has | Location |
|------|---------------|----------|
| OAuth (GitHub, Google) | Yes | `orchestrator/src/routes/auth.ts` |
| JWT sessions | Yes | `orchestrator/src/services/auth.ts` |
| PostgreSQL | Yes | `orchestrator/src/database/db.ts` |
| Redis sessions | Yes | `orchestrator/src/index.ts` |
| AES encryption | Yes | `orchestrator/src/services/auth.ts` |
| User model | Yes | `orchestrator/src/database/schema.sql` |
| Next.js frontend | Yes | `studio/` |
| Stripe (partial) | Yes | Referenced in schema |

---

## What to Build

### Backend (orchestrator)

1. **Crypto service** (`services/jumper/crypto.ts`)
   - Wrap user's C/C++ WASM code
   - `deriveEncryptionKey(oauthSub, serverSecret) → AES key`
   - `generateMnemonic() → 24 words`
   - `encrypt/decrypt` functions

2. **Identity service** (`services/jumper/identity.ts`)
   - First OAuth → generate mnemonic → encrypt → store
   - Second OAuth → encrypt same mnemonic → store as backup
   - Recovery → decrypt with either OAuth

3. **Secrets service** (`services/jumper/secrets.ts`)
   - CRUD for encrypted secrets
   - Per-environment storage
   - Team sharing (re-encrypt for other users)

4. **Routes** (`routes/jumper/`)
   - `/identity/*` - Initialize, link, recover
   - `/projects/*` - CRUD projects
   - `/secrets/*` - CRUD secrets
   - `/team/*` - Invite, manage
   - `/devices/*` - CLI tokens
   - `/billing/*` - Stripe

### Frontend (studio)

1. **Dashboard** (`app/jumper/`)
   - Projects list
   - Secrets table (add, edit, delete)
   - Environment tabs (dev, staging, prod)
   - Team management

### CLI (new package)

1. **@jumper/cli** (`packages/jumper-cli/`)
   - `jumper login` - Browser OAuth
   - `jumper set KEY value` - Add secret
   - `jumper run -- cmd` - Inject secrets & run

---

## Database Tables to Add

```sql
-- See full schema in INTEGRATION_SPEC.md

jumper_identities     -- Encrypted mnemonics per OAuth provider
jumper_projects       -- User's projects/workspaces
jumper_environments   -- dev, staging, prod per project
jumper_secrets        -- Encrypted secret values
jumper_secret_access  -- Team member access grants
jumper_team_members   -- Project membership
jumper_audit_log      -- Access logging
jumper_device_tokens  -- CLI authentication
jumper_subscriptions  -- Billing state
```

---

## Key Flows

### 1. First-Time Setup

```
User: npx jumper login
  → Browser opens jumper.dev/authorize
  → User clicks "Login with GitHub"
  → OAuth completes, returns sub: "github|12345"
  → Server: No identity exists for this user
  → Generate random mnemonic
  → encryptionKey = HKDF(sub + SERVER_SECRET)
  → encryptedBlob = AES-GCM(mnemonic, encryptionKey)
  → Store in jumper_identities.github_encrypted_blob
  → Prompt: "Add Google for backup recovery?"
  → If yes, repeat for Google
  → Create device token for CLI
  → Done
```

### 2. New Device Login

```
User: npx jumper login (on new laptop)
  → Browser opens jumper.dev/authorize
  → User clicks "Login with GitHub"
  → OAuth returns sub: "github|12345"
  → Server: Identity exists for this user
  → Fetch encryptedBlob from jumper_identities
  → encryptionKey = HKDF(sub + SERVER_SECRET)
  → mnemonic = decrypt(encryptedBlob, encryptionKey)
  → Create new device token
  → Done (user has access to all secrets)
```

### 3. Add Secret

```
User: npx jumper set DATABASE_URL "postgres://..."
  → CLI sends: POST /projects/my-app/environments/dev/secrets
    { name: "DATABASE_URL", value: "postgres://..." }
  → Server: Verify device token
  → Fetch user's mnemonic (decrypt via their session)
  → Derive encryption key from mnemonic
  → encryptedValue = AES-GCM(value, key)
  → Store in jumper_secrets
  → Done
```

### 4. Run with Secrets

```
User: npx jumper run -- npm start
  → CLI sends: GET /projects/my-app/environments/dev/secrets/export
  → Server: Verify device token
  → Fetch all secrets for environment
  → Decrypt each with user's key
  → Return { DATABASE_URL: "postgres://...", ... }
  → CLI: Inject into process.env
  → CLI: spawn("npm", ["start"])
```

---

## Environment Variables Needed

```bash
# Add to existing db_editor env
JUMPER_SERVER_SECRET=your-32-char-secret-here

# Stripe (for billing)
STRIPE_SECRET_KEY=sk_...
STRIPE_WEBHOOK_SECRET=whsec_...
STRIPE_PRICE_ID=price_...  # $19.99/mo product
```

---

## File Structure to Create

```
orchestrator/src/
├── services/jumper/
│   ├── crypto.ts         # WASM wrapper
│   ├── identity.ts       # Identity management
│   ├── secrets.ts        # Secrets CRUD
│   └── billing.ts        # Stripe
├── routes/jumper/
│   ├── index.ts          # Mount all routes
│   ├── identity.ts
│   ├── projects.ts
│   ├── secrets.ts
│   ├── team.ts
│   ├── devices.ts
│   └── billing.ts
└── wasm/
    └── crypto.wasm       # Compiled from C/C++

studio/src/app/jumper/
├── page.tsx              # Dashboard
├── projects/
│   └── [slug]/
│       ├── page.tsx
│       └── secrets/page.tsx
└── billing/page.tsx

packages/jumper-cli/
├── package.json
├── bin/jumper.js
└── src/
    ├── index.ts
    ├── commands/
    └── api.ts
```

---

## Priority Order

1. **Crypto service** - Core of everything
2. **Identity endpoints** - Login/recovery flow
3. **Secrets CRUD** - Basic functionality
4. **CLI `run` command** - Core value prop
5. **Dashboard UI** - Web management
6. **Billing** - Monetization
7. **Team sharing** - Collaboration
8. **CI integrations** - Vercel, GitHub Actions

---

## Test Scenarios

1. New user signs up with GitHub → can add secrets
2. Same user logs in on new device → sees same secrets
3. User adds Google backup → can recover if GitHub lost
4. User runs `jumper run -- npm start` → secrets injected
5. User invites teammate → teammate can access secrets
6. Trial expires → user prompted to pay
7. User exports secrets → gets JSON/env format

---

## Questions for User

Before implementing:

1. Where is the C/C++ wallet derivation code? (Path to files)
2. Should CLI be separate npm package or part of monorepo?
3. Preferred domain for Jumper? (jumper.dev? getjumper.io?)
4. Start with single OAuth (GitHub) or require two from start?
5. Any existing Stripe account/products to use?
