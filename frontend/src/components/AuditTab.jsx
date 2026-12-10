import { useState } from "react";
import { ShieldCheck, ShieldAlert, RefreshCw, BookmarkCheck } from "lucide-react";
import { ApiError, auditApi } from "../api/client";
import { formatUtcTimestamp, truncateHash } from "../utils/format";

const ACTIONS = [
  "",
  "LOGIN",
  "LOGIN_FAILED",
  "LOGOUT",
  "REGISTER",
  "UPLOAD",
  "SHARE",
  "REVOKE",
  "VIEW",
  "DOWNLOAD",
  "DELETE",
  "ACCESS_DENIED",
  "SHARE_DENIED",
  "REVOKE_DENIED",
  "DELETE_DENIED",
  "AUDIT_DENIED",
];

export default function AuditTab({ user, events, integrity, onReloadAudit }) {
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function applyFilters(nextAction, nextOutcome) {
    setError("");
    setBusy(true);
    try {
      await onReloadAudit({ action: nextAction, outcome: nextOutcome });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit events.");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateCheckpoint() {
    setError("");
    setStatusMsg("");
    setBusy(true);
    try {
      const cp = await auditApi.createCheckpoint();
      setStatusMsg(`HMAC Checkpoint created at seq #${cp.seq_num}.`);
      await onReloadAudit({ action: actionFilter, outcome: outcomeFilter });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create checkpoint.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      {integrity && (
        <div
          className={`alert ${integrity.is_valid ? "alert-success" : "alert-error"}`}
          role="status"
        >
          {integrity.is_valid ? (
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : (
            <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          )}
          <div>
            <strong>
              {integrity.is_valid
                ? "Cryptographic Hash Chain & HMAC Checkpoints Intact"
                : "TAMPERING DETECTED IN AUDIT CHAIN"}
            </strong>
            <div style={{ fontSize: "0.82rem", marginTop: 3 }}>
              {integrity.is_valid ? (
                <>
                  Verified {integrity.total_events} event(s) · Head Hash:{" "}
                  <span className="mono">{truncateHash(integrity.latest_hash, 14, 10)}</span> ·{" "}
                  {integrity.verified_checkpoints} checkpoint(s)
                </>
              ) : (
                integrity.failure_reason
              )}
            </div>
          </div>
        </div>
      )}

      {statusMsg && (
        <div className="alert alert-info" role="status">
          <span>{statusMsg}</span>
        </div>
      )}
      {error && (
        <div className="alert alert-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      <div
        className="card"
        style={{
          marginBottom: 16,
          display: "flex",
          flexWrap: "wrap",
          gap: 12,
          alignItems: "end",
          justifyContent: "space-between",
        }}
      >
        <div style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="audit-action-filter">Action</label>
            <select
              id="audit-action-filter"
              className="select"
              value={actionFilter}
              onChange={(e) => {
                const val = e.target.value;
                setActionFilter(val);
                applyFilters(val, outcomeFilter);
              }}
            >
              {ACTIONS.map((a) => (
                <option key={a || "ALL"} value={a}>
                  {a || "All Actions"}
                </option>
              ))}
            </select>
          </div>

          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="audit-outcome-filter">Outcome</label>
            <select
              id="audit-outcome-filter"
              className="select"
              value={outcomeFilter}
              onChange={(e) => {
                const val = e.target.value;
                setOutcomeFilter(val);
                applyFilters(actionFilter, val);
              }}
            >
              <option value="">All Outcomes</option>
              <option value="SUCCESS">SUCCESS</option>
              <option value="FAILURE">FAILURE</option>
            </select>
          </div>
        </div>

        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            onClick={() => applyFilters(actionFilter, outcomeFilter)}
          >
            <RefreshCw size={14} /> Verify &amp; Refresh
          </button>
          {user?.role === "ADMIN" && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={handleCreateCheckpoint}
            >
              <BookmarkCheck size={14} /> Create HMAC Checkpoint
            </button>
          )}
        </div>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Seq</th>
              <th>Action</th>
              <th>Outcome</th>
              <th>Actor</th>
              <th>Document</th>
              <th>Target User</th>
              <th>Timestamp (UTC)</th>
              <th>Chain Hashes (Prev → Current)</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 ? (
              <tr>
                <td colSpan={8} style={{ textAlign: "center", color: "var(--slate-500)", padding: 24 }}>
                  No audit events match the current filter.
                </td>
              </tr>
            ) : (
              events.map((ev) => (
                <tr key={ev.id}>
                  <td className="mono">#{ev.seq_num}</td>
                  <td>
                    <strong>{ev.action}</strong>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        ev.outcome === "SUCCESS" ? "badge-success" : "badge-failure"
                      }`}
                    >
                      {ev.outcome}
                    </span>
                  </td>
                  <td>{ev.actor_email || "System / Unauthenticated"}</td>
                  <td>{ev.document_title || (ev.document_id ? truncateHash(ev.document_id, 8, 4) : "—")}</td>
                  <td>{ev.target_user_email || "—"}</td>
                  <td className="mono" style={{ fontSize: "0.78rem" }}>
                    {formatUtcTimestamp(ev.occurred_at)}
                  </td>
                  <td className="mono" style={{ fontSize: "0.75rem", color: "var(--slate-600)" }}>
                    <div title={ev.prev_hash}>P: {truncateHash(ev.prev_hash, 8, 6)}</div>
                    <div title={ev.event_hash}>C: {truncateHash(ev.event_hash, 8, 6)}</div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
