/**
 * AURA — Auth.js route handler for Next.js App Router.
 *
 * This file exports the GET and POST handlers from Auth.js.
 * All security configuration is in lib/auth.ts.
 */
import { handlers } from "@/lib/auth";

export const { GET, POST } = handlers;
