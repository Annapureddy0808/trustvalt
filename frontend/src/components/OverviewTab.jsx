import { ShieldCheck, ShieldAlert, AlertTriangle, Activity } from "lucide-react";
import { formatUtcTimestamp } from "../utils/format";

export default function OverviewTab({
  myDocsCount,
  sharedWithMeCount,
  activeSharesCount,
  activity,
  integrity,
  onNavigate,
}) {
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
                ? "Audit Hash Chain Verified"
                : "Audit Integrity Alert"}
            </strong>{" "}
            —{" "}
            {integrity.is_valid
              ? `${integrity.total_events} sequential events verified across ${integrity.verified_checkpoints} HMAC checkpoint(s).`
              : integrity.failure_reason}
          </div>
        </div>
      )}

      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label">My Documents</div>
          <div className="kpi-value">{myDocsCount}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Shared With Me</div>
          <div className="kpi-value">{sharedWithMeCount}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Active Shares</div>
          <div className="kpi-value">{activeSharesCount}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Denied Attempts</div>
          <div className="kpi-value" style={{ color: "var(--rose-700)" }}>
            {activity?.denied_access_attempts ?? 0}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Downloads</div>
          <div className="kpi-value">{activity?.download_events ?? 0}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Failed Logins</div>
          <div className="kpi-value" style={{ color: "var(--amber-700)" }}>
            {activity?.failed_logins ?? 0}
          </div>
        </div>
      </div>

      <div className="card">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            marginBottom: 14,
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Activity size={18} color="#2563EB" />
            <h3 style={{ margin: 0, fontSize: "1rem" }}>
              Recent Security Activity
            </h3>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => onNavigate("audit")}
          >
            View Full Audit Log
          </button>
        </div>

        {!activity?.recent_events?.length ? (
          <p style={{ color: "var(--slate-500)", margin: 0 }}>
            No security events recorded for your scope yet.
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Action</th>
                  <th>Outcome</th>
                  <th>Actor</th>
                  <th>Document</th>
                  <th>Timestamp (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {activity.recent_events.slice(0, 12).map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono">#{ev.seq_num}</td>
                    <td>
                      <strong>{ev.action}</strong>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          ev.outcome === "SUCCESS"
                            ? "badge-success"
                            : "badge-failure"
                        }`}
                      >
                        {ev.outcome === "FAILURE" && <AlertTriangle size={12} />}
                        {ev.outcome}
                      </span>
                    </td>
                    <td>{ev.actor_email || "Unauthenticated / System"}</td>
                    <td>{ev.document_title || "—"}</td>
                    <td className="mono" style={{ fontSize: "0.79rem" }}>
                      {formatUtcTimestamp(ev.occurred_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
