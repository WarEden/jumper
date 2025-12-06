# Jumper Project Context

## Overview
Jumper is a direct competitor to Doppler - a secrets management platform with the same great DX but using a unique security model.

## Security Architecture
- Uses **Solana key derivation** with **OAuth** to decrypt mnemonics on the backend
- Not a "crypto bro" project - the crypto is purely for security, not blockchain integration

## Pricing Model
- **$19.99/month** for:
  - Unlimited seats
  - 100 profiles
  - 1000 secrets

## Business Goals
1. Provide enterprise-grade secrets management without enterprise pricing
2. Offer same DX as Doppler at a fraction of the cost

## Architecture

Jumper is built as a **backend-agnostic** product with three main packages:

```
packages/
├── core/     # @jumper/core - Pure TypeScript library
├── cli/      # @jumper/cli - Command line tool
└── web/      # @jumper/web - React dashboard (TODO)
```

### @jumper/core
- Pure TypeScript, zero side effects
- All I/O through adapters (storage, auth, audit)
- Crypto engine with AES-256-GCM, HKDF, BIP39 mnemonics
- VaultManager for projects/environments/secrets
- IdentityManager for OAuth-based key derivation

### @jumper/cli
- `jumper login` - Mock OAuth (real OAuth TODO)
- `jumper init` - Initialize project
- `jumper set/get/list/delete` - Secret management
- `jumper run -- <cmd>` - Inject secrets and run command
- Uses file storage in `~/.jumper/data/`

### Adapters
- `createMemoryStorageAdapter()` - For testing
- `createMockAuthAdapter()` - For testing without real OAuth
- File storage adapter in CLI for local secrets

## Usage

```bash
# Install and build
npm install
npm run build

# Use CLI
cd packages/cli
node bin/jumper.js login
node bin/jumper.js init my-project
node bin/jumper.js set DATABASE_URL "postgres://localhost/mydb"
node bin/jumper.js run -- npm start
```

## Integration Plans
- Use Jumper as the secrets manager for the "db_editor" backend project
- Offer db_editor users Jumper at 50% off as a value-add
- Eventually create @jumper/adapter-db-editor for plugin integration

## Related Projects
- **db_editor**: Backend project located at `C:\Users\user\Desktop\projects\db_editor`

## Next Steps
1. Create @jumper/web React dashboard
2. Create mock server for API testing
3. Implement real OAuth flow in CLI
4. Add team collaboration features
5. Build db_editor plugin adapter
