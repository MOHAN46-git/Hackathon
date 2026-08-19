/**
 * AURA — Next.js middleware for authentication protection.
 *
 * Protects all routes except public ones (auth callbacks, health, static assets).
 * Uses Auth.js auth() to validate the session JWT.
 */
import { auth } from "@/lib/auth";
import { type NextRequest, NextResponse } from "next/server";

// Public routes that do not require authentication
const PUBLIC_PATHS = [
  "/api/auth",   // Auth.js callbacks
  "/signin",     // Sign-in page
  "/",           // Landing page
];

export default auth(function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;

  // Allow public paths and static assets
  const isPublic =
    PUBLIC_PATHS.some((p) => pathname.startsWith(p)) ||
    pathname.startsWith("/_next") ||
    pathname.startsWith("/favicon");

  if (isPublic) {
    return NextResponse.next();
  }

  // Auth.js injects the session; if missing, redirect to sign-in
  const session = (req as any).auth;
  if (!session) {
    return NextResponse.redirect(new URL("/signin", req.url));
  }

  return NextResponse.next();
});

export const config = {
  matcher: [
    // Match all routes except static files
    "/((?!_next/static|_next/image|favicon.ico).*)",
  ],
};
