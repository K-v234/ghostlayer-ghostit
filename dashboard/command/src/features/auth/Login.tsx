import { useState, type FormEvent } from "react";
import { login } from "../../lib/api";
import { useSession } from "../../stores/session";

export function Login() {
  const setToken = useSession((s) => s.setToken);
  const [user, setUser] = useState("admin"); const [pass, setPass] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { setToken(await login(user, pass)); } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  };
  return (
    <main className="login">
      <form onSubmit={submit} aria-label="Sign in">
        <h1>Ghost Command</h1>
        <p className="muted">Security operations workspace</p>
        <label>Username<input value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" /></label>
        <label>Password<input type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="current-password" /></label>
        {err && <p className="error" role="alert">{err}</p>}
        <button disabled={busy || !pass}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </main>
  );
}
