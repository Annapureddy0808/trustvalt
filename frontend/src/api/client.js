const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

let inMemoryCsrfToken = "";

function readCookie(name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : "";
}

export function setCsrfToken(token) {
  inMemoryCsrfToken = token || "";
}

export function getCsrfToken() {
  return inMemoryCsrfToken || readCookie("tv_csrf");
}

export class ApiError extends Error {
  constructor(status, message, data = null) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

async function apiRequest(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});

  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json");
  }

  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    credentials: "include",
    body:
      options.json !== undefined
        ? JSON.stringify(options.json)
        : options.body,
  });

  if (options.rawResponse) {
    if (!response.ok) {
      let detail = `Request failed (${response.status})`;
      try {
        const errBody = await response.json();
        if (errBody?.detail) detail = errBody.detail;
      } catch {
        // Ignore non-JSON error body
      }
      throw new ApiError(response.status, detail);
    }
    return response;
  }

  let data = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    data = await response.json();
  }

  if (!response.ok) {
    const detail =
      typeof data?.detail === "string"
        ? data.detail
        : Array.isArray(data?.detail)
          ? data.detail.map((d) => d.msg || "Validation error").join("; ")
          : `Request failed (${response.status})`;
    throw new ApiError(response.status, detail, data);
  }

  return data;
}

export const authApi = {
  async register(payload) {
    const res = await apiRequest("/api/auth/register", {
      method: "POST",
      json: payload,
    });
    setCsrfToken(res.csrf_token);
    return res;
  },
  async login(payload) {
    const res = await apiRequest("/api/auth/login", {
      method: "POST",
      json: payload,
    });
    setCsrfToken(res.csrf_token);
    return res;
  },
  async logout() {
    const res = await apiRequest("/api/auth/logout", { method: "POST" });
    setCsrfToken("");
    return res;
  },
  async me() {
    const user = await apiRequest("/api/auth/me");
    try {
      const csrf = await apiRequest("/api/auth/csrf");
      setCsrfToken(csrf.csrf_token);
    } catch {
      // Non-fatal if cookie already present
    }
    return user;
  },
};

export const documentsApi = {
  listMine() {
    return apiRequest("/api/documents/mine");
  },
  listSharedWithMe() {
    return apiRequest("/api/documents/shared-with-me");
  },
  getDetails(documentId) {
    return apiRequest(`/api/documents/${documentId}`);
  },
  upload(file, title) {
    const formData = new FormData();
    formData.append("file", file);
    if (title && title.trim()) {
      formData.append("title", title.trim());
    }
    return apiRequest("/api/documents", {
      method: "POST",
      body: formData,
    });
  },
  remove(documentId) {
    return apiRequest(`/api/documents/${documentId}`, {
      method: "DELETE",
    });
  },
  fetchPreview(documentId, watermark = false) {
    return apiRequest(
      `/api/documents/${documentId}/preview?watermark=${watermark ? "true" : "false"}`,
      { rawResponse: true }
    );
  },
  fetchDownload(documentId) {
    return apiRequest(`/api/documents/${documentId}/download`, {
      rawResponse: true,
    });
  },
  getTimeline(documentId) {
    return apiRequest(`/api/documents/${documentId}/timeline`);
  },
};

export const sharingApi = {
  searchUsers(query) {
    const encoded = encodeURIComponent(query);
    return apiRequest(`/api/users/search?q=${encoded}`);
  },
  listDocumentShares(documentId) {
    return apiRequest(`/api/documents/${documentId}/shares`);
  },
  listOutgoing() {
    return apiRequest("/api/shares/outgoing");
  },
  share(documentId, recipientId, permission) {
    return apiRequest(`/api/documents/${documentId}/shares`, {
      method: "POST",
      json: { recipient_id: recipientId, permission },
    });
  },
  revoke(documentId, shareId) {
    return apiRequest(`/api/documents/${documentId}/shares/${shareId}/revoke`, {
      method: "POST",
    });
  },
};

export const auditApi = {
  listEvents({ action = "", outcome = "", limit = 100 } = {}) {
    const params = new URLSearchParams();
    if (action) params.set("action", action);
    if (outcome) params.set("outcome", outcome);
    params.set("limit", String(limit));
    return apiRequest(`/api/audit/events?${params.toString()}`);
  },
  verify() {
    return apiRequest("/api/audit/verify");
  },
  activity() {
    return apiRequest("/api/audit/activity");
  },
  createCheckpoint() {
    return apiRequest("/api/audit/checkpoints", { method: "POST" });
  },
};
