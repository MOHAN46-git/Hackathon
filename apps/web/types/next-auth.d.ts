import "next-auth";
import { DefaultSession } from "next-auth";

declare module "next-auth" {
  interface Session {
    user: {
      aura_user_id: string;
      display_name: string | null;
      email: string | null;
    } & DefaultSession["user"];
  }

  interface User {
    aura_user_id?: string;
    display_name?: string | null;
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    aura_user_id?: string;
    display_name?: string | null;
    email?: string | null;
  }
}
