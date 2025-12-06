/**
 * Auth Adapter Interface
 *
 * Implement this interface to connect Jumper to different auth systems:
 * - MockAuthAdapter (testing)
 * - CLIAuthAdapter (browser OAuth + local token storage)
 * - WebAuthAdapter (session-based)
 * - DbEditorAuthAdapter (reuse db_editor's auth)
 */

import type { AuthUser, OAuthResult, SessionToken } from '../types.js';

export interface AuthAdapter {
  // ---------------------------------------------------------------------------
  // Current User
  // ---------------------------------------------------------------------------

  /**
   * Get the currently authenticated user.
   * How this works depends on the context:
   * - CLI: Read from stored device token
   * - Web: Read from session/cookie
   * - API: Read from Authorization header
   */
  getCurrentUser(): Promise<AuthUser | null>;

  // ---------------------------------------------------------------------------
  // OAuth
  // ---------------------------------------------------------------------------

  /**
   * Get the OAuth authorization URL for a provider.
   * User should be redirected to this URL to start the OAuth flow.
   *
   * @param provider - 'github' | 'google'
   * @param state - CSRF protection state token
   * @param redirectUri - Where to redirect after OAuth (optional, uses default)
   */
  getOAuthUrl(provider: string, state: string, redirectUri?: string): string;

  /**
   * Handle OAuth callback and exchange code for user info.
   *
   * @param provider - 'github' | 'google'
   * @param code - Authorization code from OAuth callback
   * @param state - State token for CSRF verification
   */
  handleOAuthCallback(provider: string, code: string, state: string): Promise<OAuthResult>;

  // ---------------------------------------------------------------------------
  // Sessions
  // ---------------------------------------------------------------------------

  /**
   * Create a new session for a user.
   * Returns tokens that can be used for subsequent requests.
   */
  createSession(userId: string): Promise<SessionToken>;

  /**
   * Validate a session token and return the user if valid.
   */
  validateSession(token: string): Promise<AuthUser | null>;

  /**
   * Revoke/invalidate a session.
   */
  revokeSession(token: string): Promise<void>;

  /**
   * Refresh an expired access token using a refresh token.
   */
  refreshSession?(refreshToken: string): Promise<SessionToken | null>;
}

// ============================================================================
// Mock Auth Adapter (for testing)
// ============================================================================

export interface MockAuthAdapterOptions {
  /** Pre-seed users for testing */
  users?: AuthUser[];
  /** Auto-login as this user */
  autoLoginUserId?: string;
}

/**
 * Create a mock auth adapter for testing.
 * Simulates OAuth without real providers.
 */
export function createMockAuthAdapter(options: MockAuthAdapterOptions = {}): AuthAdapter {
  const users = new Map<string, AuthUser>();
  const sessions = new Map<string, string>(); // token -> userId
  let currentUserId: string | null = options.autoLoginUserId ?? null;

  // Seed initial users
  for (const user of options.users ?? []) {
    users.set(user.id, user);
  }

  return {
    async getCurrentUser(): Promise<AuthUser | null> {
      if (!currentUserId) return null;
      return users.get(currentUserId) ?? null;
    },

    getOAuthUrl(provider: string, state: string): string {
      // Return a fake URL that would redirect back with the state
      return `http://localhost:3333/mock-oauth?provider=${provider}&state=${state}`;
    },

    async handleOAuthCallback(provider: string, code: string, _state: string): Promise<OAuthResult> {
      // In mock mode, the "code" is treated as the email
      const email = code || `user-${Date.now()}@example.com`;
      const sub = `${provider}|${Buffer.from(email).toString('base64')}`;

      return {
        provider,
        sub,
        email,
        name: email.split('@')[0],
      };
    },

    async createSession(userId: string): Promise<SessionToken> {
      const token = `mock_${userId}_${Date.now()}`;
      sessions.set(token, userId);
      currentUserId = userId;

      return {
        accessToken: token,
        expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000), // 24 hours
      };
    },

    async validateSession(token: string): Promise<AuthUser | null> {
      const userId = sessions.get(token);
      if (!userId) return null;
      return users.get(userId) ?? null;
    },

    async revokeSession(token: string): Promise<void> {
      const userId = sessions.get(token);
      sessions.delete(token);
      if (userId === currentUserId) {
        currentUserId = null;
      }
    },
  };
}
