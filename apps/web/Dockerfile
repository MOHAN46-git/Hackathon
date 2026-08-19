# AURA — Next.js Production Dockerfile
#
# Multi-stage build: deps → builder → runner
# Security properties:
#   - node:22-alpine base (minimal attack surface)
#   - Non-root user (nextjs) for runtime
#   - No .env file copied into image
#   - No development dependencies in production image

FROM node:22-alpine AS base
ENV NODE_ENV=production

# Install security updates
RUN apk add --no-cache libc6-compat

# ── Dependencies stage ────────────────────────────────────────────────────────
FROM base AS deps

WORKDIR /app

# Copy package files for dependency caching
COPY package.json package-lock.json ./

# Install ALL dependencies (needed for build)
RUN npm ci

# ── Builder stage ─────────────────────────────────────────────────────────────
FROM base AS builder

WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY . .

# Build the Next.js application
# Environment variables required at build time must be provided
# as build args — no secrets should be baked into the image.
RUN npm run build

# ── Runner stage (production) ─────────────────────────────────────────────────
FROM base AS runner

WORKDIR /app

# Create non-root user
RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 nextjs

# Copy only production build artifacts
COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

# Switch to non-root user
USER nextjs

EXPOSE 3000

ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

# Health check
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD wget -q --spider http://localhost:3000/ || exit 1

CMD ["node", "server.js"]
