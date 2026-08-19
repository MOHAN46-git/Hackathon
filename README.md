# AURA — Sprint 0 / P0 Foundation

**AURA** (AI-Powered Life & Work Automation Platform) — secure platform foundation for future product development.

> **Status**: Sprint 0 / P0 Foundation — Awaiting Independent SG-01 Security Review

---

## Architecture

```
Browser
  │
  │  AURA session JWT (HttpOnly cookie — no provider tokens)
  ▼
Next.js / Auth.js (BFF layer)
  │
  │  Short-lived AURA backend JWT (HS256, sub=AURA_UUID, iss=aura-bff, aud=aura-api)
  │  Never sent to browser. Provider tokens discarded after identity resolution.
  ▼
FastAPI (apps/api)
  │
  │  Validates AURA JWT (explicit HS256 allowlist, fail-closed)
  │  Uses AURA internal UUID — never email, never provider identity headers
  ▼
PostgreSQL
  │
  │  users + external_identities
  │  UNIQUE(issuer, subject) — authoritative identity boundary
  ▼
AURA internal UUID (authoritative identity)
```

### Identity Flow

```
OIDC Provider → Auth.js validates identity
                   ↓
        Extract (issuer, subject) from TRUSTED library output
                   ↓
        BFF calls /internal/identity/resolve
                   ↓
        get_or_create_user(issuer, subject) → AURA UUID
                   ↓
        Provider tokens DISCARDED (not stored anywhere)
                   ↓
        Auth.js session: { aura_user_id, display_name, email }
```

---

## Prerequisites

| Tool | Required Version |
|------|-----------------|
| Node.js | ≥ 22.0.0 |
| Python | ≥ 3.12 |
| npm | ≥ 11.0.0 |
| Docker + Docker Compose | Latest stable |
| Git | Latest stable |
| PostgreSQL (via Docker) | 16+ |

---

## Quick Start

### 1. Clone

```bash
git clone https://github.com/MOHAN46-git/Hackathon.git aura
cd aura
```

### 2. Environment Configuration

```bash
# Copy the root example
cp .env.example .env.local   # Fill in real values

# Copy the web example
cp apps/web/.env.local.example apps/web/.env.local

# Set these required values:
#   AUTH_SECRET          — openssl rand -base64 32
#   OIDC_CLIENT_ID       — from Google Cloud Console
#   OIDC_CLIENT_SECRET   — from Google Cloud Console
#   AURA_JWT_SECRET      — openssl rand -base64 48 (DIFFERENT from AUTH_SECRET)
#   DATABASE_URL         — see below
```

### 3. Start PostgreSQL

```bash
docker-compose up postgres -d
# Wait for health check to pass
```

### 4. Run Database Migrations

```bash
cd apps/api

# Install Python dependencies
pip install -e ".[dev]"

# Configure DATABASE_URL in environment first
export DATABASE_URL=postgresql+asyncpg://aura_app:aura_dev_change_me@localhost:5432/aura_dev
export AURA_JWT_SECRET="<your-secret-here>"
export AURA_JWT_ISSUER=aura-bff
export AURA_JWT_AUDIENCE=aura-api
export ALLOWED_ORIGINS=http://localhost:3000

# Run migrations
alembic upgrade head

# Verify migration state
alembic check
```

### 5. Start the API

```bash
# From apps/api/
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### 6. Start the Web App

```bash
cd apps/web
npm install
npm run dev
```

The web app will be available at `http://localhost:3000`.

---

## Running Tests

### Backend Tests (all tests including security)

```bash
cd apps/api

# Configure test environment
export APP_ENV=test
export DATABASE_URL=sqlite+aiosqlite:///:memory:
export AURA_JWT_SECRET=test-secret-for-unit-tests-minimum-32-chars-ok
export AURA_JWT_ISSUER=aura-bff
export AURA_JWT_AUDIENCE=aura-api
export ALLOWED_ORIGINS=http://localhost:3000

# Run all tests
pytest tests/ -v

# Run security tests specifically
pytest tests/test_jwt_validation.py tests/test_bola.py tests/test_identity_mapping.py tests/test_request_id.py tests/test_log_redaction.py tests/test_cors_config.py -v
```

### Frontend Tests

```bash
cd apps/web
npm test
npm run typecheck
npm run lint
```

### Dependency Vulnerability Scans

```bash
# Python
cd apps/api
pip-audit

# Node.js
cd apps/web
npm audit
```

---

## Security Model

### SG01-01 — Provider Token Isolation

Provider tokens (access_token, refresh_token, id_token) are **discarded** after OIDC identity resolution. They are never persisted to:

- The Auth.js session cookie
- The BFF→API JWT
- Any database table
- Browser storage (localStorage, sessionStorage)
- Browser-readable cookies
- Application logs
- React props or serialized server components

The browser session contains only: `{ aura_user_id, display_name, email }`

### SG01-02 — Immutable Identity Boundary

```
(issuer, subject) → AURA internal UUID
```

- `UNIQUE(issuer, subject)` enforced at the database level
- Email never used for identity lookup or account linking
- Different providers with the same subject → different AURA identities
- Email changes do not affect AURA identity
- Concurrency-safe via `INSERT ... ON CONFLICT DO NOTHING`

### BFF → API Authentication

- Short-lived AURA backend JWT (HS256, 5-minute lifetime)
- Separate secret from AUTH_SECRET
- Claims: `sub=AURA_UUID, iss=aura-bff, aud=aura-api, iat, exp`
- FastAPI validates: signature, algorithm allowlist, issuer, audience, expiration, required claims
- Fails closed on any validation failure

### Authorization / BOLA

- Resource ownership derived exclusively from JWT `sub` claim (AURA UUID)
- User-supplied user_id values in request body/query params are ignored for authorization
- Non-owned resources return 404 (non-enumerating) to prevent resource existence leakage

---

## Redis Decision

**Redis is excluded from Sprint 0.**

Auth.js uses stateless JWT cookies. No Sprint-0 requirement justifies Redis.

Known limitation: logout does not immediately invalidate other active sessions (see SECURITY.md for logout revocation limitation).

Redis will be reconsidered when a genuine product requirement appears (e.g., real-time features, token revocation).

---

## Repository Structure

```
aura/
├── apps/
│   ├── web/                    # Next.js 16 + TypeScript + Auth.js
│   │   ├── app/
│   │   │   ├── api/auth/[...nextauth]/route.ts
│   │   │   ├── page.tsx
│   │   │   └── layout.tsx
│   │   ├── lib/
│   │   │   ├── auth.ts          # Auth.js config (provider token isolation)
│   │   │   ├── backend-auth.ts  # BFF→API JWT minting
│   │   │   └── __tests__/
│   │   │       └── session-token-exposure.test.ts
│   │   ├── middleware.ts
│   │   ├── Dockerfile
│   │   └── package.json
│   │
│   └── api/                    # FastAPI + Python 3.12
│       ├── app/
│       │   ├── auth/jwt_validator.py   # JWT validation (explicit allowlist)
│       │   ├── core/
│       │   │   ├── config.py           # Pydantic settings (startup validation)
│       │   │   ├── database.py         # Async SQLAlchemy
│       │   │   └── logging.py          # Structured logging + redaction
│       │   ├── middleware/request_id.py
│       │   ├── models/user.py          # users, external_identities, ProfilePreference
│       │   ├── routers/
│       │   │   ├── preferences.py      # BOLA-protected resource endpoints
│       │   │   └── internal.py         # Identity resolution endpoint
│       │   └── services/identity.py   # get_or_create_user
│       ├── alembic/
│       │   └── versions/0001_create_users_and_external_identities.py
│       ├── tests/
│       │   ├── conftest.py
│       │   ├── test_jwt_validation.py  # 11 JWT security tests
│       │   ├── test_bola.py            # 6 BOLA security tests
│       │   ├── test_identity_mapping.py # 5 identity security tests
│       │   ├── test_request_id.py      # 8 request ID security tests
│       │   ├── test_log_redaction.py   # 12 log redaction security tests
│       │   └── test_cors_config.py     # 5 CORS security tests
│       ├── Dockerfile
│       └── pyproject.toml
│
├── packages/
│   └── shared/                 # Shared TypeScript types (session schema)
│
├── infra/
│   └── docker/postgres/init.sql  # Least-privilege PostgreSQL role setup
│
├── .github/
│   └── workflows/ci.yml        # CI: lint + typecheck + tests + audit + migrations
│
├── docker-compose.yml
├── .env.example
├── README.md
└── SECURITY.md
```
