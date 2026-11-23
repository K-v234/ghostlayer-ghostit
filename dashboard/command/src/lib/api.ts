import { useSession } from "../stores/session";

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export const API_BASE = (import.meta.env?.VITE_API_BASE as string | undefined) ?? "";   // same origin by default (served by Ghost Core)

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = useSession.getState().token;
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const res = await fetch(API_BASE + path, { ...init, headers });
  if (res.status === 401) {
    useSession.getState().setToken(null);                       // expired or revoked: back to the login screen
    throw new ApiError(401, "Session expired");
  }
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.detail ?? j.error ?? msg; } catch { /* not json */ }
    throw new ApiError(res.status, String(msg));
  }
  return (await res.json()) as T;
}

export async function login(username: string, password: string): Promise<string> {
  const res = await fetch(API_BASE + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) });
  if (!res.ok) throw new ApiError(res.status, res.status === 401 ? "Invalid credentials" : "Login failed");
  return (await res.json()).token as string;
}
