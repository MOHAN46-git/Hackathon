/**
 * AURA Shared Types — Browser-visible session schema.
 *
 * SG01-01: This is the ONLY data the browser should be able to access
 * about the authenticated user. Provider tokens must never appear here.
 *
 * This type serves as the authoritative documentation of what the client session
 * is permitted to contain. It is enforced by the Auth.js session callback.
 */
export interface AuraClientSession {
  user: {
    /** AURA internal user UUID. Safe to expose for client-side routing/display. */
    aura_user_id: string;
    /** Display name from provider (profile data). Null if not provided. */
    display_name: string | null;
    /** Email for display purposes only. Null if not provided. */
    email: string | null;
    // Fields that must NEVER appear here:
    //   access_token — provider bearer credential (FORBIDDEN)
    //   refresh_token — provider bearer credential (FORBIDDEN)
    //   id_token — provider ID token (FORBIDDEN)
    //   provider_account_id — provider's raw subject (not needed client-side)
    //   client_secret — OAuth secret (FORBIDDEN)
  };
  /** ISO 8601 session expiry timestamp. */
  expires: string;
}

export interface AuraApiError {
  error: string;
  request_id?: string;
}
