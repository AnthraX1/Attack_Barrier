const TOKEN_KEY = "attack_barrier_token";
const USER_KEY = "attack_barrier_user";
const SESSION_COOKIE = "ab_session";

export interface CurrentUser {
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    return localStorage.getItem(TOKEN_KEY);
  },

  setToken(token: string, username = "admin"): void {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, username);
    document.cookie = `${SESSION_COOKIE}=1; path=/; SameSite=Lax`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    document.cookie = `${SESSION_COOKIE}=; path=/; max-age=0`;
  },

  getCurrentUser(): CurrentUser | null {
    if (!this.getToken()) return null;
    const username = localStorage.getItem(USER_KEY) || "admin";
    return {
      name: username,
      username,
      email: "loopback operator",
      avatar: "",
      role: "operator",
    };
  },
};
