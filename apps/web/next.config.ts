import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",

  // Security headers
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "X-Frame-Options",
            value: "DENY",
          },
          {
            key: "X-Content-Type-Options",
            value: "nosniff",
          },
          {
            key: "X-XSS-Protection",
            value: "1; mode=block",
          },
          {
            key: "Referrer-Policy",
            value: "strict-origin-when-cross-origin",
          },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=()",
          },
        ],
      },
    ];
  },

  // Do not expose server-side environment variables to the browser
  // Only NEXT_PUBLIC_ prefixed vars are available client-side.
  // AURA_JWT_SECRET, AUTH_SECRET, OIDC_CLIENT_SECRET must never be NEXT_PUBLIC_.
  experimental: {
    // Server Actions for future BFF interactions
    serverActions: {
      allowedOrigins: [
        process.env.NEXTAUTH_URL ?? "http://localhost:3000",
      ],
    },
  },
};

export default nextConfig;
