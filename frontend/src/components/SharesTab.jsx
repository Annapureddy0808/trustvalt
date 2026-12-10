import { useState } from "react";
import { ShieldOff, Info } from "lucide-react";
import { ApiError, sharingApi } from "../api/client";
import { formatUtcTimestamp } from "../utils/format";

export default function SharesTab({ shares, onRefresh }) {
  const [filter, setFilter] = useState("ACTIVE");
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState("");

  const activeShares = shares.filter((s) => s.status === "ACTIVE");
  const revokedShares = shares.filter((s) => s.status === "REVOKED");
  const displayed = filter === "ACTIVE" ? activeShares : revokedShares;

  async function handleRevoke(share) {
    setError("");
    setBusyId(share.id);
    try {
      await sharingApi.revoke(share.document_id, share.id);
      await onRefresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke share.");
    } finally {
      setBusyId("");
    }
  }

  return (
    <div>
      <div className="alert alert-info">
        <Info size={18} style={{ flexShrink: 0, marginTop: 2 }} />
        <div>
          <strong>Immediate Revocation Policy:</strong> Revoking a share updates
          PostgreSQL transactionally with zero authorization cache—every future
          view, preview, download, and range request is rejected immediately.
          (Note: server revocation cannot erase files already downloaded or
          captured before revocation.)
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
        <button
          type="button"
          className={`btn ${filter === "ACTIVE" ? "btn-primary" : "btn-secondary"}`}
          onClick={() => setFilter("ACTIVE")}
        >
          Active Shares ({activeShares.length})
        </button>
        <button
          type="button"
          className={`btn ${filter === "REVOKED" ? "btn-primary" : "btn-secondary"}`}
          onClick={() => setFilter("REVOKED")}
        >
          Revoked Shares ({revokedShares.length})
        </button>
      </div>

      {displayed.length === 0 ? (
        <div className="card" style={{ color: "var(--slate-500)" }}>
          No {filter.toLowerCase()} shares found.
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Document</th>
                <th>Recipient</th>
                <th>Permission</th>
                <th>Status</th>
                <th>Granted (UTC)</th>
                <th>{filter === "ACTIVE" ? "Action" : "Revoked (UTC)"}</th>
              </tr>
            </thead>
            <tbody>
              {displayed.map((s) => (
                <tr key={s.id}>
                  <td>
                    <strong>{s.document_title || s.document_id}</strong>
                  </td>
                  <td>
                    <div>{s.recipient_name}</div>
                    <div style={{ fontSize: "0.78rem", color: "var(--slate-500)" }}>
                      {s.recipient_email}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        s.permission === "DOWNLOAD" ? "badge-download" : "badge-view"
                      }`}
                    >
                      {s.permission}
                    </span>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        s.status === "ACTIVE" ? "badge-success" : "badge-revoked"
                      }`}
                    >
                      {s.status}
                    </span>
                  </td>
                  <td className="mono" style={{ fontSize: "0.79rem" }}>
                    {formatUtcTimestamp(s.created_at)}
                  </td>
                  <td>
                    {s.status === "ACTIVE" ? (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={busyId === s.id}
                        onClick={() => handleRevoke(s)}
                      >
                        <ShieldOff size={13} />
                        {busyId === s.id ? "Revoking..." : "Revoke"}
                      </button>
                    ) : (
                      <span className="mono" style={{ fontSize: "0.79rem" }}>
                        {formatUtcTimestamp(s.revoked_at)}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
