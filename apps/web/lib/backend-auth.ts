/**
 * AURA — BFF → FastAPI Backend Authentication (backend-auth.ts)
 *
 * Mints short-lived AURA backend JWTs for server-to-server calls.
 *
 * Security properties:
 *   - AURA_JWT_SECRET is separate from AUTH_SECRET (different secrets)
 *   - JWT contains only minimum required claims (sub, iss, aud, iat, exp)
 *   - NO provider access tokens included
 *   - NO provider refresh tokens included
 *   - NO OAuth authorization codes included
 *   - Short lifetime (default 300 seconds / 5 minutes)
 *   - Never sent to browser
 *   - Never logged
 *
 * Claims:
 *   sub = AURA internal user UUID (from authenticated session)
 *   iss = AURA_JWT_ISSUER (configured, e.g. "aura-bff")
 *   aud = AURA_JWT_AUDIENCE (configured, e.g. "aura-api")
 *   iat = issued at timestamp
 *   exp = expiration (iat + AURA_JWT_LIFETIME_SECONDS)
 */
import { SignJWT } from "jose";

// ── Configuration (server-side only) ─────────────────────────────────────────
function getJwtConfig(): {
  secret: Uint8Array;
  issuer: string;
  audience: string;
  lifetimeSeconds: number;
} {
  const secret = process.env.AURA_JWT_SECRET;
  if (!secret) {
    throw new Error("AURA_JWT_SECRET is not configured");
  }
  if (secret.length < 32) {
    throw new Error("AURA_JWT_SECRET must be at least 32 characters");
  }

  return {
    secret: new TextEncoder().encode(secret),
    issuer: process.env.AURA_JWT_ISSUER ?? "aura-bff",
    audience: process.env.AURA_JWT_AUDIENCE ?? "aura-api",
    lifetimeSeconds: parseInt(process.env.AURA_JWT_LIFETIME_SECONDS ?? "300", 10),
  };
}

/**
 * Mint a short-lived AURA backend JWT for a server-to-server API call.
 *
 * @param auraUserId - The AURA internal user UUID (from authenticated session)
 * @param additionalClaims - Optional extra claims (must not include provider tokens)
 * @returns Signed JWT string (HS256)
 */
export async function mintBackendJwt(
  auraUserId: string,
  additionalClaims?: Record<string, unknown>
): Promise<string> {
  const config = getJwtConfig();
  const now = Math.floor(Date.now() / 1000);

  const payload: Record<string, unknown> = {
    // AURA internal UUID — not email, not provider subject
    sub: auraUserId,
    iss: config.issuer,
    aud: config.audience,
    iat: now,
    exp: now + config.lifetimeSeconds,
    // Provider tokens deliberately excluded:
    //   No: access_token
    //   No: refresh_token
    //   No: id_token
    //   No: authorization_code
  };

  // Merge safe additional claims (if provided)
  if (additionalClaims) {
    // Explicitly block provider credential smuggling in additional claims
    const forbidden = [
      "access_token",
      "refresh_token",
      "id_token",
      "authorization_code",
      "client_secret",
    ];
    for (const key of forbidden) {
      if (key in additionalClaims) {
        throw new Error(
          `Security: Provider credential '${key}' must not be included in AURA backend JWT`
        );
      }
    }
    Object.assign(payload, additionalClaims);
  }

  return new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256" })
    .sign(config.secret);
}

/**
 * Make an authenticated request to the AURA FastAPI backend.
 * Automatically mints and attaches a short-lived AURA backend JWT.
 *
 * For use in Next.js Server Components and Route Handlers only.
 * NEVER call this from client-side code.
 */
export async function fetchFromApi(
  auraUserId: string,
  path: string,
  init?: RequestInit
): Promise<Response> {
  const apiUrl = process.env.AURA_API_URL ?? "http://localhost:8000";
  const token = await mintBackendJwt(auraUserId);

  const headers = new Headers(init?.headers);
  headers.set("Authorization", `Bearer ${token}`);
  headers.set("Content-Type", "application/json");

  return fetch(`${apiUrl}${path}`, {
    ...init,
    headers,
  });
}
