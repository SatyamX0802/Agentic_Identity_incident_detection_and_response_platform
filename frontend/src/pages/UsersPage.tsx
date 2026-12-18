import { useState, type FormEvent } from "react";
import { Notice, PageHeader, SkeletonTable, errorMessage, formatTime, useLoader } from "../components/ui";
import { api } from "../lib/api";
import type { Role, UserPublic } from "../types/api";

export function UsersPage({ currentUserId }: { currentUserId: string }) {
  const { data, error, loading, refresh } = useLoader(() => api.listUsers(), []);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  async function run(fn: () => Promise<string>) {
    setBusy(true);
    setMsg(null);
    try {
      setMsg({ tone: "ok", text: await fn() });
      await refresh();
    } catch (err) {
      setMsg({ tone: "error", text: errorMessage(err, "The change failed.") });
    } finally {
      setBusy(false);
    }
  }

  function create(e: FormEvent) {
    e.preventDefault();
    void run(async () => {
      const u = await api.createUser({ username: username.trim(), email: email.trim(), password, role });
      setUsername("");
      setEmail("");
      setPassword("");
      return `Created ${u.username} (${u.role}).`;
    });
  }

  const toggleActive = (u: UserPublic) =>
    run(async () => {
      await api.updateUser(u.user_id, { is_active: !u.is_active });
      return `${u.username} ${u.is_active ? "deactivated; their sessions were ended" : "reactivated"}.`;
    });
  const toggleRole = (u: UserPublic) =>
    run(async () => {
      const next: Role = u.role === "admin" ? "analyst" : "admin";
      await api.updateUser(u.user_id, { role: next });
      return `${u.username} is now ${next === "admin" ? "an administrator" : "an analyst"}.`;
    });

  return (
    <div className="space-y-5">
      <PageHeader title="Users" intro="Local accounts. Administrators manage users, settings and connectivity checks; analysts investigate and decide incidents." />
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      {error && <Notice tone="error">{error}</Notice>}

      <form onSubmit={create} className="panel grid gap-3 p-4 sm:grid-cols-5 sm:items-end">
        <label><span className="label">Username</span><input className="field" required minLength={3} value={username} onChange={(e) => setUsername(e.target.value)} /></label>
        <label><span className="label">Email</span><input className="field" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label><span className="label">Password</span><input className="field" type="password" required minLength={8} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <label><span className="label">Role</span>
          <select className="field" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            <option value="analyst">Analyst</option><option value="admin">Administrator</option>
          </select>
        </label>
        <button type="submit" className="btn-primary" disabled={busy}>Create user</button>
      </form>

      {loading && !data ? <SkeletonTable rows={4} cols={4} /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-line text-muted"><tr>
              <th className="px-3 py-2 font-bold">User</th><th className="px-3 py-2 font-bold">Role</th><th className="px-3 py-2 font-bold">Status</th>
              <th className="px-3 py-2 font-bold">Created</th><th className="px-3 py-2 font-bold"><span className="sr-only">Actions</span></th>
            </tr></thead>
            <tbody>
              {data?.items.map((u) => {
                const self = u.user_id === currentUserId;
                return (
                  <tr key={u.user_id} className="border-b border-line/60">
                    <td className="px-3 py-2"><strong>{u.username}</strong>{self && <span className="text-muted"> (you)</span>}<div className="text-muted">{u.email}</div></td>
                    <td className="px-3 py-2">{u.role === "admin" ? "Administrator" : "Analyst"}</td>
                    <td className={`px-3 py-2 ${u.is_active ? "text-ok" : "text-bad"} font-bold`}>{u.is_active ? "Active" : "Deactivated"}</td>
                    <td className="px-3 py-2 text-muted">{formatTime(u.created_at)}</td>
                    <td className="px-3 py-2">
                      <div className="flex justify-end gap-2">
                        <button type="button" className="btn-secondary" disabled={busy || self} onClick={() => void toggleRole(u)}>
                          {u.role === "admin" ? "Make analyst" : "Make administrator"}
                        </button>
                        <button type="button" className={u.is_active ? "btn-danger" : "btn-secondary"} disabled={busy || self} onClick={() => void toggleActive(u)}>
                          {u.is_active ? "Deactivate" : "Reactivate"}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
