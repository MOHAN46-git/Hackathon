/**
 * AURA — Landing page
 */
import { auth } from "@/lib/auth";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "AURA — AI-Powered Life & Work Automation",
  description: "Sprint 0 / P0 Foundation — Secure Platform",
};

export default async function HomePage() {
  const session = await auth();

  return (
    <main style={{ fontFamily: "system-ui", padding: "2rem", maxWidth: "600px", margin: "0 auto" }}>
      <h1>AURA</h1>
      <p>AI-Powered Life &amp; Work Automation Platform</p>
      <p style={{ color: "#666", fontSize: "0.9rem" }}>Sprint 0 / P0 Foundation</p>

      {session ? (
        <div>
          <p>Welcome, {session.user?.display_name ?? session.user?.email ?? "AURA User"}</p>
          <a href="/api/auth/signout">Sign out</a>
        </div>
      ) : (
        <div>
          <a href="/api/auth/signin/google">Sign in with Google</a>
        </div>
      )}
    </main>
  );
}
