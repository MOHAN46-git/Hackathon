/**
 * AURA — Auth.js Configuration (auth.ts)
 *
 * SG01-01 CRITICAL: Provider tokens are DISCARDED after identity resolution.
 *
 * Architecture:
 *   OIDC auth → validate identity → obtain (issuer, subject) → resolve AURA UUID
 *   → establish AURA session (no provider tokens) → discard provider credentials
 *
 * The browser-visible session contains ONLY:
 *   - aura_user_id: AURA internal UUID
 *   - display_name: safe display string
 *   - email: optional display info
 *
 * Provider credentials that MUST NOT appear in session:
 *   - access_token
 *   - refresh_token
 *   - id_token
 *   - provider bearer tokens
 *   - authorization codes
 *   - client secrets
 *
 * These values must never appear via:
 *   - useSession()
 *   - /api/auth/session
 *   - React props
 *   - serialized server components
 *   - localStorage / sessionStorage
 *   - browser-readable cookies
 *   - client logs
 */
import NextAuth from "next-auth";
import type { NextAuthConfig, Session, User } from "next-auth";
import type { JWT } from "next-auth/jwt";

// ── AURA session shape ────────────────────────────────────────────────────────
// This is the ONLY data the browser can access about the authenticated user.
export interface AuraSession extends Session {
  user: {
    aura_user_id: string;
    display_name: string | null;
    email: string | null;
  };
}

// ── Auth.js configuration ─────────────────────────────────────────────────────
export const authConfig: NextAuthConfig = {
  providers: [
    // Generic OIDC provider (Google configured via env vars)
    // Support for other OIDC providers can be added here without changing architecture.
    {
      id: "google",
      name: "Google",
      type: "oidc",
      issuer: process.env.OIDC_ISSUER ?? "https://accounts.google.com",
      clientId: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      // PKCE is enabled by default for OIDC providers in Auth.js v5
      // State parameter validation is handled by Auth.js internally
    },
  ],

  // ── Session configuration ────────────────────────────────────────────────
  session: {
    strategy: "jwt",
    // Short session lifetime for Sprint 0. Proportionate to security requirements.
    maxAge: 8 * 60 * 60, // 8 hours
    updateAge: 60 * 60,  // Refresh session token every 1 hour
  },

  // ── Cookie configuration ─────────────────────────────────────────────────
  cookies: {
    sessionToken: {
      options: {
        httpOnly: true,           // Not accessible to browser JavaScript
        secure: process.env.APP_ENV === "production", // HTTPS only in production
        sameSite: "lax",          // CSRF protection
        path: "/",
      },
    },
    callbackUrl: {
      options: {
        httpOnly: true,
        secure: process.env.APP_ENV === "production",
        sameSite: "lax",
        path: "/",
      },
    },
    csrfToken: {
      options: {
        httpOnly: true,
        secure: process.env.APP_ENV === "production",
        sameSite: "lax",
        path: "/",
      },
    },
  },

  // ── Callbacks ────────────────────────────────────────────────────────────
  callbacks: {
    /**
     * JWT callback — runs server-side only.
     *
     * SG01-01: Provider tokens (access_token, refresh_token, id_token) are
     * DELIBERATELY NOT persisted into the AURA JWT session token.
     *
     * We extract ONLY the OIDC (issuer, subject) pair to resolve the AURA UUID.
     * Provider bearer credentials are allowed to expire naturally — they are
     * not needed for Sprint 0 since we use AURA-issued backend JWTs.
     */
    async jwt({ token, account, profile }): Promise<JWT> {
      if (account && profile) {
        // First sign-in: extract identity information from provider.
        // account.access_token, account.refresh_token are present here
        // but are deliberately NOT stored in the token.

        const issuer = account.iss ?? // Provider-reported issuer
          (account.provider === "google"
            ? "https://accounts.google.com"
            : account.provider);
        const subject = account.providerAccountId; // Stable provider subject

        // Resolve AURA internal UUID via the backend
        const auraUserId = await resolveAuraUser(
          issuer,
          subject,
          profile.email ?? null,
          (profile.name ?? profile.email ?? null) as string | null
        );

        // Store ONLY AURA identity — NO provider tokens
        return {
          ...token,
          aura_user_id: auraUserId,
          display_name: (profile.name ?? null) as string | null,
          email: (profile.email ?? null) as string | null,
          // Explicitly ensure provider credentials are NOT stored:
          // access_token: undefined  ← provider token DISCARDED
          // refresh_token: undefined ← provider token DISCARDED
          // id_token: undefined      ← provider token DISCARDED
        };
      }

      // Subsequent requests: return existing AURA token
      // Provider tokens were never stored — nothing to worry about
      return token;
    },

    /**
     * Session callback — determines what the browser can see.
     *
     * SG01-01: Only AURA-safe fields are exposed.
     * Provider tokens are NEVER passed to the session.
     */
    session({ session, token }): Session {
      return {
        ...session,
        user: {
          // AURA internal UUID — safe to expose for client-side routing/display
          aura_user_id: (token.aura_user_id as string) ?? "",
          // Safe display information
          display_name: (token.display_name as string | null) ?? null,
          email: (token.email as string | null) ?? null,
          // Explicitly NO provider credentials:
          // access_token: omitted
          // refresh_token: omitted
          // id_token: omitted
        },
      };
    },
  },

  // ── Auth.js built-in security ────────────────────────────────────────────
  // The following are provided by Auth.js and documented here for SG-01 evidence:
  //   ✓ CSRF protection: built-in CSRF token validation on POST callbacks
  //   ✓ State parameter: validated by Auth.js OIDC flow
  //   ✓ PKCE: enabled for OIDC providers by default in Auth.js v5
  //   ✓ Callback URL validation: Auth.js validates redirect URLs
  //   ✓ Logout: clears the session JWT cookie via signOut()
  //
  // AURA additions:
  //   ✓ HttpOnly cookies
  //   ✓ Secure cookies in production
  //   ✓ SameSite=Lax (CSRF mitigation)
  //   ✓ Provider tokens discarded after identity resolution
};

/**
 * Resolve the AURA internal UUID for the given OIDC (issuer, subject) pair.
 *
 * Calls the FastAPI backend with a trusted server-to-server request.
 * This runs server-side only during the JWT callback — never in the browser.
 */
async function resolveAuraUser(
  issuer: string,
  subject: string,
  emailAtLogin: string | null,
  displayName: string | null
): Promise<string> {
  const apiUrl = process.env.AURA_API_URL ?? "http://localhost:8000";

  // Use the BFF→API JWT for this internal call
  const { mintBackendJwt } = await import("./backend-auth");
  const internalToken = await mintBackendJwt(
    "system",  // Internal system call for identity resolution
    { purpose: "identity_resolution" }
  );

  const response = await fetch(`${apiUrl}/internal/identity/resolve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${internalToken}`,
    },
    body: JSON.stringify({
      issuer,
      subject,
      email_at_login: emailAtLogin,
      display_name: displayName,
    }),
  });

  if (!response.ok) {
    throw new Error(`Identity resolution failed: ${response.status}`);
  }

  const data = await response.json();
  return data.aura_user_id as string;
}

export const { handlers, auth, signIn, signOut } = NextAuth(authConfig);
