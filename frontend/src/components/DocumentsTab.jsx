import { useState } from "react";
import {
  Upload,
  Eye,
  Download,
  Share2,
  Trash2,
  Copy,
  Check,
  FileText,
  Lock,
} from "lucide-react";
import { ApiError, documentsApi } from "../api/client";
import { formatBytes, formatUtcTimestamp, truncateHash } from "../utils/format";

export default function DocumentsTab({
  mode, // "mine" | "shared"
  documents,
  onRefresh,
  onOpenPreview,
  onOpenManage,
}) {
  const [selectedFile, setSelectedFile] = useState(null);
  const [title, setTitle] = useState("");
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [copiedId, setCopiedId] = useState("");

  async function handleUpload(e) {
    e.preventDefault();
    if (!selectedFile) return;
    setError("");
    setUploading(true);
    try {
      await documentsApi.upload(selectedFile, title);
      setSelectedFile(null);
      setTitle("");
      e.target.reset();
      await onRefresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Upload failed.");
    } finally {
      setUploading(false);
    }
  }

  async function handleDownload(doc) {
    setError("");
    try {
      const response = await documentsApi.fetchDownload(doc.id);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.original_filename || "document";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      await onRefresh();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `Access Denied (${err.status}): ${err.message}`
          : "Download failed."
      );
    }
  }

  async function handleDelete(doc) {
    if (!window.confirm(`Permanently delete "${doc.title}"?`)) return;
    setError("");
    try {
      await documentsApi.remove(doc.id);
      await onRefresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed.");
    }
  }

  function copyFingerprint(doc) {
    navigator.clipboard?.writeText(doc.sha256_fingerprint);
    setCopiedId(doc.id);
    setTimeout(() => setCopiedId(""), 1600);
  }

  return (
    <div>
      {error && (
        <div className="alert alert-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      {mode === "mine" && (
        <div className="card" style={{ marginBottom: 20 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <Upload size={18} color="#2563EB" />
            <h3 style={{ margin: 0, fontSize: "1rem" }}>Upload Private Document</h3>
          </div>
          <form
            onSubmit={handleUpload}
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: 12,
              alignItems: "end",
            }}
          >
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="upload-title">Document Title (optional)</label>
              <input
                id="upload-title"
                className="input"
                type="text"
                maxLength={255}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Q4 Board Memo"
              />
            </div>

            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="upload-file">
                File (PDF, PNG, JPEG, WebP, TXT, CSV, JSON)
              </label>
              <input
                id="upload-file"
                className="input"
                type="file"
                required
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={uploading || !selectedFile}
            >
              <Lock size={15} />
              {uploading ? "Encrypting & Hashing..." : "Upload Privately"}
            </button>
          </form>
        </div>
      )}

      {documents.length === 0 ? (
        <div className="card" style={{ textAlign: "center", padding: 36 }}>
          <FileText size={32} color="#94a3b8" />
          <p style={{ color: "var(--slate-500)", marginTop: 10 }}>
            {mode === "mine"
              ? "No documents uploaded yet. Files you upload remain private by default."
              : "No documents are currently shared with your account."}
          </p>
        </div>
      ) : (
        <div className="doc-grid">
          {documents.map((doc) => {
            const perm = doc.my_permission || "OWNER";
            const canDownload = perm === "OWNER" || perm === "DOWNLOAD";
            return (
              <article key={doc.id} className="doc-card">
                <div className="doc-card-head">
                  <div>
                    <h4 className="doc-title">{doc.title}</h4>
                    <div style={{ fontSize: "0.8rem", color: "var(--slate-500)", marginTop: 3 }}>
                      {doc.original_filename}
                    </div>
                  </div>
                  <span
                    className={`badge ${
                      perm === "OWNER"
                        ? "badge-owner"
                        : perm === "DOWNLOAD"
                          ? "badge-download"
                          : "badge-view"
                    }`}
                  >
                    {perm}
                  </span>
                </div>

                <div className="doc-meta">
                  <span>{doc.mime_type}</span>
                  <span>·</span>
                  <span>{formatBytes(doc.size_bytes)}</span>
                  <span>·</span>
                  <span>{formatUtcTimestamp(doc.created_at)}</span>
                </div>

                {doc.owner_email && (
                  <div style={{ fontSize: "0.82rem", color: "var(--slate-600)" }}>
                    Owner: <strong>{doc.owner_name}</strong> ({doc.owner_email})
                  </div>
                )}

                <div className="fingerprint-box" title={doc.sha256_fingerprint}>
                  <span>
                    <strong>SHA-256:</strong>{" "}
                    <span className="mono">{truncateHash(doc.sha256_fingerprint, 14, 10)}</span>
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => copyFingerprint(doc)}
                    aria-label="Copy SHA-256 fingerprint"
                  >
                    {copiedId === doc.id ? <Check size={13} /> : <Copy size={13} />}
                  </button>
                </div>

                <div className="card-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => onOpenPreview(doc)}
                  >
                    <Eye size={14} /> Preview
                  </button>

                  {canDownload && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => handleDownload(doc)}
                    >
                      <Download size={14} /> Download
                    </button>
                  )}

                  {mode === "mine" && (
                    <>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => onOpenManage(doc)}
                      >
                        <Share2 size={14} /> Share &amp; Timeline
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => handleDelete(doc)}
                      >
                        <Trash2 size={14} /> Delete
                      </button>
                    </>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
