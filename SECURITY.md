# AURA — Security Model (SECURITY.md)

**Sprint 0 / P0 Foundation**

This document describes the security controls implemented in Sprint 0.
It does not claim controls that are not actually implemented.

---

## Authentication Trust Boundary

```
OIDC Provider (e.g. Google)
        ↓ validates identity via OIDC protocol
Auth.js (Next.js BFF)
        ↓ extracts (issuer, subject) from trusted library output
        ↓ discards provider bearer credentials
        ↓ resolves AURA internal UUID
AURA Session (HttpOnly JWT cookie)
        ↓ contains: { aura_user_id, display_name, email }
        ↓ contains NO provider tokens
Next.js / BFF mints AURA backend JWT
        ↓ { sub=AURA_UUID, iss=aura-bff, aud=aura-api, iat, exp }
        ↓ 5-minute lifetime
        ↓ never sent to browser
FastAPI validates AURA backend JWT
        ↓ explicit HS256 allowlist (never trusts attacker-controlled alg)
        ↓ validates: signature, issuer, audience, expiration, required claims
        ↓ fails closed on any failure
PostgreSQL
```

---

## Identity Model

### Authoritative Identity Principle

```
(issuer, subject) → AURA internal user UUID
```

- The `external_identities` table holds the mapping with `UNIQUE(issuer, subject)`.
- This constraint is `(issuer, subject)` composite — NOT `UNIQUE(subject)` alone.
- Two different providers can share the same subject string; they map to different AURA identities.
- Email is stored as optional profile data. It is **never** used for identity resolution or account linking.
- Changing email does not change AURA identity.
- Accounts are never auto-linked based on email.

### Identity Resolution Flow

1. Auth.js extracts `issuer` and `subject` from validated OIDC token (trusted library output).
2. BFF calls `/internal/identity/resolve` with AURA backend JWT.
3. FastAPI calls `get_or_create_user(issuer, subject)`.
4. If `(issuer, subject)` exists → return mapped AURA UUID.
5. If new → create `users` record + `external_identities` record atomically.
6. Concurrent first-logins are handled via `INSERT ... ON CONFLICT DO NOTHING` + re-select.

---

## Authorization Model

- Every protected resource is owned by a `user_id` (AURA internal UUID).
- Ownership is determined from the validated JWT `sub` claim — never from request body, query params, or headers.
- Resources not owned by the authenticated user return `404` (non-enumerating) to prevent resource existence enumeration.
- Unauthenticated requests receive `401`.

---

## Provider Token Handling (SG01-01)

**Provider access tokens and refresh tokens are DISCARDED** immediately after OIDC identity resolution.

They are never:
- Stored in the Auth.js session JWT cookie
- Returned by `/api/auth/session`
- Returned by `useSession()`
- Placed in React props or serialized server components
- Stored in localStorage or sessionStorage
- Logged
- Included in the AURA backend JWT

The Auth.js library may transiently hold provider credentials during the OAuth exchange callback. This is permitted as a library implementation detail, but AURA deliberately does not persist these credentials beyond identity resolution.

**Browser-visible session schema** (authoritative):

```typescript
{
  user: {
    aura_user_id: string;    // AURA internal UUID
    display_name: string | null;  // Display only
    email: string | null;         // Display only
    // access_token: ABSENT
    // refresh_token: ABSENT
    // id_token: ABSENT
  };
  expires: string;  // ISO 8601
}
```

---

## Secret Handling

| Secret | Purpose | Where it lives |
|--------|---------|----------------|
| `AUTH_SECRET` | Auth.js JWT cookie signing | Server-side only (BFF). Never in browser. |
| `OIDC_CLIENT_SECRET` | OAuth client secret | Server-side only (BFF). Never in browser. |
| `AURA_JWT_SECRET` | AURA BFF→API JWT signing | Server-side only (BFF + API). Never in browser. |
| `DATABASE_URL` | PostgreSQL connection | Server-side only (API). |
| PostgreSQL passwords | DB auth | Server-side only (API + Docker). |

Rules:
- `AUTH_SECRET` and `AURA_JWT_SECRET` **must** be different secrets.
- All secrets must be at least 32 characters, cryptographically random.
- Secrets are never committed to version control.
- `.env.example` contains only placeholders.
- Startup validation rejects placeholder/weak secrets in production.

---

## Logging Policy

Structured JSON logging via structlog.

**Logged** (safe):
- Timestamp
- Request ID (validated/regenerated)
- HTTP method + route
- Response status
- Latency
- AURA internal user UUID (where appropriate for audit)
- Request/action names

**Never logged**:
- `Authorization` header values
- `Cookie` header values
- `password` fields
- `access_token`, `refresh_token`, `id_token`
- `client_secret`
- `AURA_JWT_SECRET`, `AUTH_SECRET`
- `DATABASE_URL` (may contain credentials)
- Any OAuth authorization codes
- Bearer tokens (pattern-redacted even if they appear in string values)
- JWT values (pattern-redacted via regex)

Redaction is centralized in `app/core/logging.py` using explicit field name lists and token patterns. It is **not** overbroad — fields like `keyboard_shortcut` or `barcode` that contain common substrings are not redacted.

---

## Request ID Security

All `X-Request-ID` values are validated against a strict allowlist:

```
^[a-zA-Z0-9\-]{1,64}$
```

Values containing:
- Newlines (`\n`, `\r`)
- Control characters
- Slashes, spaces, or other injection vectors
- More than 64 characters

...are **regenerated** as fresh UUID v4 values before reaching logs or response headers. The raw invalid value is never logged.

---

## Session Security (Auth.js Controls)

Auth.js provides the following security controls (not manually reimplemented by AURA):

| Control | Status | Implementation |
|---------|--------|----------------|
| CSRF protection | ✓ Active | Auth.js CSRF token on POST callbacks |
| State parameter | ✓ Active | Auth.js OIDC flow state validation |
| PKCE | ✓ Active | Auth.js v5 enables PKCE for OIDC by default |
| Callback URL validation | ✓ Active | Auth.js validates redirect URLs |
| HttpOnly cookies | ✓ Active | Configured in auth.ts cookieOptions |
| Secure cookies | ✓ Production | `secure: APP_ENV === "production"` |
| SameSite=Lax | ✓ Active | Configured in auth.ts cookieOptions |
| Session expiration | ✓ Active | 8-hour maxAge, 1-hour updateAge |

AURA additions:
- Provider tokens discarded after identity resolution (not a default Auth.js behavior)
- Explicit session schema with only AURA-safe fields
- Short BFF→API JWT lifetime (5 minutes)

---

## Logout Limitation (Known Limitation)

**Sprint 0 uses stateless JWT cookies.**

Logout clears the browser-side session JWT cookie via Auth.js `signOut()`. This immediately removes the user's session from the browser.

**Known limitation**: Other active sessions (e.g., different browser, device) continue to be valid until they expire naturally (up to 8 hours).

**Mitigation**: Session maxAge is kept at 8 hours — proportionate for Sprint 0.

**Upgrade path**: When immediate centralized session revocation becomes a product requirement, introduce Redis-backed session storage or a token blocklist. This is a P1+ decision that does not block Sprint 0.

---

## CORS Configuration

The FastAPI backend uses an explicit environment-derived origin allowlist:

```python
ALLOWED_ORIGINS=http://localhost:3000  # dev
ALLOWED_ORIGINS=https://app.yourproduct.com  # production
```

Production startup validation **rejects** wildcard CORS (`*`) with credentials.

Wildcard CORS without credentials is never used because AURA uses `allow_credentials=True`.

---

## PostgreSQL Security

Development:
- PostgreSQL bound to `127.0.0.1:5432` only (not `0.0.0.0`).
- Application role `aura_app` has `NOSUPERUSER NOCREATEDB NOCREATEROLE`.
- Superuser credentials are not used by the application runtime.

Production expectations (not managed by Sprint 0 infrastructure):
- PostgreSQL must be on a **private network** — not publicly accessible.
- **TLS** must be configured (`sslmode=require` or `sslmode=verify-full`).
- Per-environment credentials (dev/test/staging/prod must not share secrets).
- Inbound access restricted to application host only.

---

## Redis Decision

**Redis is excluded from Sprint 0.**

No Sprint-0 requirement justifies the added complexity and attack surface of Redis.

Redis will be introduced only when a genuine requirement appears (e.g., real-time features, token revocation, rate limiting).

Reference: [Section 17, Implementation Plan]

---

## Environment Separation

| Config Item | Development | Test | Staging | Production |
|-------------|-------------|------|---------|------------|
| Database | `aura_dev` | In-memory SQLite | `aura_staging` | `aura_prod` |
| OAuth credentials | Dev client | Test mocks | Staging client | Prod client |
| `AURA_JWT_SECRET` | Unique per env | Test-only secret | Unique | Unique |
| `AUTH_SECRET` | Unique per env | Test-only | Unique | Unique |
| Debug mode | Allowed | Allowed | Off | Off |
| CORS | localhost:3000 | localhost:3000 | Staging domain | Prod domain |

Environments **must not share** production databases, OAuth credentials, signing keys, or secrets.

---

## Dependency Security

- Python dependencies audited via `pip-audit`
- Node.js dependencies audited via `npm audit`
- Dependency checks run in CI on every push/PR
- Lockfiles committed (`package-lock.json`)
- Unresolved vulnerabilities are documented with severity, affected version, and SG-01 block status

---

## Known Security Assumptions (Sprint 0)

1. **HS256 signing**: BFF and API share `AURA_JWT_SECRET`. Both components are in the same trust boundary (monorepo, same infrastructure). Upgrade to RS256 asymmetric signing is straightforward when they are separated.

2. **No rate limiting**: Auth endpoints are not rate-limited in Sprint 0. Rate limiting is a P1+ concern.

3. **Logout revocation**: Stateless JWT sessions mean logout doesn't immediately revoke other sessions. Documented above.

4. **Input validation**: Request body validation uses Pydantic (FastAPI). SQL injection is prevented by SQLAlchemy parameterized queries. XSS prevention relies on React's default escaping.

5. **TLS termination**: Sprint 0 assumes TLS is terminated at a load balancer/reverse proxy. Internal service communication over Docker network is not encrypted in development.

---

## Responsible Disclosure

If you discover a security vulnerability in AURA, please report it responsibly.

**Contact**: [Replace with actual security contact before launch]

Please do not publicly disclose vulnerabilities before coordination.

---

## Sprint 0 Scope Restriction

This is Sprint 0 / P0 Foundation only.

The following features are **NOT implemented** and **NOT authorized** for Sprint 0:

- Google Calendar integration
- Calendar OAuth scopes
- Calendar read/write
- Task management
- Workflow execution engine
- AI planning engine
- Automation connectors
- Self-healing workflows

P1 Calendar Integration authorization requires a separate SG-01 approval.
