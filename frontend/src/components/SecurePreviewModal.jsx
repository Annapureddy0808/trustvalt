import { useEffect, useState } from "react";
import { X, ShieldAlert, Droplets } from "lucide-react";
import { ApiError, documentsApi } from "../api/client";

export default function SecurePreviewModal({ doc, onClose }) {
  const [watermark, setWatermark] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [textContent, setTextContent] = useState("");
  const [blobUrl, setBlobUrl] = useState("");
  const [contentType, setContentType] = useState("");

  useEffect(() => {
    let active = true;
    let createdUrl = "";

    async function loadPreview() {
      setLoading(true);
      setError("");
      setTextContent("");
      setBlobUrl("");
      try {
        const response = await documentsApi.fetchPreview(doc.id, watermark);
        const type = response.headers.get("content-type") || doc.mime_type;
        if (!active) return;
        setContentType(type);

        if (
          type.startsWith("text/") ||
          type.includes("application/json")
        ) {
          const text = await response.text();
          if (active) setTextContent(text);
        } else {
          const blob = await response.blob();
          createdUrl = URL.createObjectURL(blob);
          if (active) setBlobUrl(createdUrl);
        }
      } catch (err) {
        if (!active) return;
        setError(
          err instanceof ApiError
            ? `Access Denied (${err.status}): ${err.message}`
            : "Unable to stream secure preview."
        );
      } finally {
        if (active) setLoading(false);
      }
    }

    loadPreview();

    return () => {
      active = false;
      if (createdUrl) URL.revokeObjectURL(createdUrl);
    };
  }, [doc.id, doc.mime_type, watermark]);

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Secure Document Preview">
      <div className="modal">
        <div className="modal-header">
          <div>
            <h3 style={{ margin: 0, fontSize: "1.06rem" }}>
              Secure Authenticated Preview — {doc.title}
            </h3>
            <div style={{ fontSize: "0.79rem", color: "var(--slate-500)", marginTop: 3 }}>
              Streamed inline via centralized backend authorization (zero public storage URLs)
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                fontSize: "0.84rem",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              <input
                type="checkbox"
                checked={watermark}
                onChange={(e) => setWatermark(e.target.checked)}
              />
              <Droplets size={14} color="#2563EB" />
              Dynamic Watermark
            </label>

            <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} aria-label="Close">
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="modal-body">
          {watermark && (
            <div className="alert alert-info" style={{ marginBottom: 14 }}>
              <span>
                <strong>Dynamic Watermark Enabled:</strong> Viewer identity and UTC timestamp
                are stamped server-side onto supported previews as an attribution deterrent
                (not an access-control boundary).
              </span>
            </div>
          )}

          {loading ? (
            <div style={{ padding: 36, textAlign: "center", color: "var(--slate-500)" }}>
              Authorizing session and streaming preview...
            </div>
          ) : error ? (
            <div className="alert alert-error" role="alert">
              <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>Preview Blocked by Zero-Trust Policy</strong>
                <div>{error}</div>
              </div>
            </div>
          ) : textContent ? (
            <pre className="preview-text">{textContent}</pre>
          ) : contentType.startsWith("image/") && blobUrl ? (
            <div style={{ textAlign: "center" }}>
              <img
                src={blobUrl}
                alt={doc.title}
                style={{ maxWidth: "100%", maxHeight: 520, borderRadius: 10 }}
              />
            </div>
          ) : blobUrl ? (
            <iframe
              title={doc.title}
              src={blobUrl}
              className="preview-frame"
            />
          ) : (
            <p style={{ color: "var(--slate-500)" }}>Preview format unavailable.</p>
          )}
        </div>
      </div>
    </div>
  );
}
