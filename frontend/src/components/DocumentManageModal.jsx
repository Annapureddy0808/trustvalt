import { useEffect, useState } from "react";
import { X, Search, UserPlus, ShieldOff, Clock } from "lucide-react";
import { ApiError, documentsApi, sharingApi } from "../api/client";
import { formatUtcTimestamp } from "../utils/format";

export default function DocumentManageModal({ doc, onClose, onUpdated }) {
  const [query, setQuery] = useState("");
  const [searchResults, setSearchResults] = useState([]);
  const [selectedUserId, setSelectedUserId] = useState("");
  const [permission, setPermission] = useState("VIEW");
  const [shares, setShares] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  async function loadDetails() {
    setLoading(true);
    setError("");
    try {
      const [sharesRes, timelineRes] = await Promise.all([
        sharingApi.listDocumentShares(doc.id),
        documentsApi.getTimeline(doc.id),
      ]);
      setShares(sharesRes.items || []);
      setTimeline(timelineRes || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load sharing details.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDetails();
  }, [doc.id]);

  async function handleSearch(e) {
    e.preventDefault();
    if (!query.trim()) return;
    setError("");
    try {
      const res = await sharingApi.searchUsers(query.trim());
      setSearchResults(res.items || []);
      if (res.items?.length) {
        setSelectedUserId(res.items[0].id);
      } else {
        setSelectedUserId("");
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "User search failed.");
    }
  }

  async function handleGrant(e) {
    e.preventDefault();
    if (!selectedUserId) return;
    setSubmitting(true);
    setError("");
    try {
      await sharingApi.share(doc.id, selectedUserId, permission);
      await loadDetails();
      await onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to share document.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRevoke(shareId) {
    setSubmitting(true);
    setError("");
    try {
      await sharingApi.revoke(doc.id, shareId);
      await loadDetails();
      await onUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke access.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Manage sharing and access timeline">
      <div className="modal">
        <div className="modal-header">
          <div>
            <h3 style={{ margin: 0, fontSize: "1.08rem" }}>
              Share &amp; Access Timeline — {doc.title}
            </h3>
            <div className="mono" style={{ fontSize: "0.75rem", color: "var(--slate-500)", marginTop: 3 }}>
              SHA-256: {doc.sha256_fingerprint}
            </div>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <div className="alert alert-error" role="alert">
              <span>{error}</span>
            </div>
          )}

          <div className="card" style={{ marginBottom: 18 }}>
            <h4 style={{ margin: "0 0 12px", fontSize: "0.95rem" }}>
              Grant Access to Registered User
            </h4>
            <form onSubmit={handleSearch} style={{ display: "flex", gap: 8, marginBottom: 12 }}>
              <input
                className="input"
                style={{ flex: 1 }}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search user by email or full name..."
              />
              <button type="submit" className="btn btn-secondary">
                <Search size={14} /> Search
              </button>
            </form>

            {searchResults.length > 0 && (
              <form
                onSubmit={handleGrant}
                style={{
                  display: "grid",
                  gridTemplateColumns: "1.4fr 1fr auto",
                  gap: 10,
                  alignItems: "center",
                }}
              >
                <select
                  className="select"
                  value={selectedUserId}
                  onChange={(e) => setSelectedUserId(e.target.value)}
                >
                  {searchResults.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.full_name} ({u.email})
                    </option>
                  ))}
                </select>

                <select
                  className="select"
                  value={permission}
                  onChange={(e) => setPermission(e.target.value)}
                >
                  <option value="VIEW">VIEW (Preview Only)</option>
                  <option value="DOWNLOAD">DOWNLOAD (View + Download)</option>
                </select>

                <button type="submit" className="btn btn-primary" disabled={submitting}>
                  <UserPlus size={14} /> Grant
                </button>
              </form>
            )}
          </div>

          <div style={{ marginBottom: 20 }}>
            <h4 style={{ margin: "0 0 10px", fontSize: "0.95rem" }}>
              Visible Access Status (Active &amp; Revoked)
            </h4>
            {loading ? (
              <p style={{ color: "var(--slate-500)" }}>Loading permissions...</p>
            ) : shares.length === 0 ? (
              <p style={{ color: "var(--slate-500)", fontSize: "0.88rem" }}>
                This document is private and has not been shared.
              </p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recipient</th>
                      <th>Access</th>
                      <th>Status</th>
                      <th>Timestamp (UTC)</th>
                      <th>Control</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shares.map((s) => (
                      <tr key={s.id}>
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
                        <td className="mono" style={{ fontSize: "0.76rem" }}>
                          {s.status === "ACTIVE"
                            ? formatUtcTimestamp(s.created_at)
                            : `Revoked: ${formatUtcTimestamp(s.revoked_at)}`}
                        </td>
                        <td>
                          {s.status === "ACTIVE" ? (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              disabled={submitting}
                              onClick={() => handleRevoke(s.id)}
                            >
                              <ShieldOff size={13} /> Revoke
                            </button>
                          ) : (
                            "—"
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div>
            <h4
              style={{
                margin: "0 0 10px",
                fontSize: "0.95rem",
                display: "flex",
                alignItems: "center",
                gap: 6,
              }}
            >
              <Clock size={16} color="#2563EB" /> Dynamic Access Timeline
            </h4>
            {timeline.length === 0 ? (
              <p style={{ color: "var(--slate-500)", fontSize: "0.88rem" }}>
                No timeline events recorded yet.
              </p>
            ) : (
              <ul className="timeline-list">
                {timeline.map((ev) => (
                  <li
                    key={ev.id}
                    className={`timeline-item ${ev.outcome === "FAILURE" ? "failure" : ""}`}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        gap: 8,
                        fontSize: "0.86rem",
                      }}
                    >
                      <span>
                        <strong>{ev.action}</strong> ({ev.outcome}) · Actor:{" "}
                        {ev.actor_email || "System"}
                        {ev.target_user_email ? ` → Target: ${ev.target_user_email}` : ""}
                      </span>
                      <span className="mono" style={{ fontSize: "0.75rem", color: "var(--slate-600)" }}>
                        {formatUtcTimestamp(ev.occurred_at)}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
