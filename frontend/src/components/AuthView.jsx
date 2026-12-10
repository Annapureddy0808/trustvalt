import { useState } from "react";
import { Lock, ShieldCheck, FileCheck2, History } from "lucide-react";
import { authApi, ApiError } from "../api/client";

export default function AuthView({ onAuthenticated }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const res =
        mode === "login"
          ? await authApi.login({ email, password })
          : await authApi.register({ email, full_name: fullName, password });
      onAuthenticated(res.user);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach authentication service.");
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="auth-shell">
      <section className="auth-hero" aria-label="TrustVault security overview">
        <div>
          <div className="brand-mark">
            <span className="brand-badge">
              <ShieldCheck size={20} />
            </span>
            <span>TrustVault</span>
          </div>
          <h1>Zero-Trust Document Vault &amp; Access Control</h1>
          <p>
            Every preview, download, share, and revocation is verified live by
            centralized backend authorization and linked into a tamper-evident
            cryptographic audit trail.
          </p>
          <ul className="pillar-list">
            <li className="pillar-item">
              <Lock size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>
                <strong>Server-Side Enforcement:</strong> HttpOnly sessions,
                CSRF validation, and private storage isolated outside the web root.
              </span>
            </li>
            <li className="pillar-item">
              <FileCheck2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>
                <strong>Strict VIEW vs DOWNLOAD:</strong> VIEW recipients preview
                inline with optional watermarks and can never download raw files.
              </span>
            </li>
            <li className="pillar-item">
              <History size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>
                <strong>Immediate Revocation &amp; Audit Chain:</strong> Revoked
                access blocks every subsequent request and logs a SHA-256 chain.
              </span>
            </li>
          </ul>
        </div>
        <div style={{ fontSize: "0.8rem", color: "#94a3b8" }}>
          Argon2id Password Security · PostgreSQL Row Locking · HMAC Checkpoints
        </div>
      </section>

      <main className="auth-panel">
        <div className="auth-card">
          <div className="auth-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "login"}
              className={`auth-tab ${mode === "login" ? "active" : ""}`}
              onClick={() => {
                setMode("login");
                setError("");
              }}
            >
              Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "register"}
              className={`auth-tab ${mode === "register" ? "active" : ""}`}
              onClick={() => {
                setMode("register");
                setError("");
              }}
            >
              Create Account
            </button>
          </div>

          <h2 style={{ margin: "0 0 6px", fontSize: "1.3rem" }}>
            {mode === "login" ? "Sign in to TrustVault" : "Create secure account"}
          </h2>
          <p style={{ margin: "0 0 20px", color: "var(--slate-500)", fontSize: "0.88rem" }}>
            {mode === "login"
              ? "Authenticate with your registered credentials."
              : "Passwords require at least 10 characters and are hashed with Argon2id."}
          </p>

          {error && (
            <div className="alert alert-error" role="alert">
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>
            {mode === "register" && (
              <div className="field">
                <label htmlFor="auth-fullname">Full Name</label>
                <input
                  id="auth-fullname"
                  className="input"
                  type="text"
                  required
                  minLength={2}
                  maxLength={150}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Mercer"
                />
              </div>
            )}

            <div className="field">
              <label htmlFor="auth-email">Work Email</label>
              <input
                id="auth-email"
                className="input"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alex@company.com"
              />
            </div>

            <div className="field">
              <label htmlFor="auth-password">Password</label>
              <input
                id="auth-password"
                className="input"
                type="password"
                required
                minLength={mode === "register" ? 10 : 1}
                maxLength={128}
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%", padding: "11px 16px" }}
              disabled={loading}
            >
              {loading
                ? "Verifying..."
                : mode === "login"
                  ? "Sign In"
                  : "Register Account"}
            </button>
          </form>
        </div>
      </main>
    </div>
  );
}
