import { useCallback, useEffect, useState } from "react";
import {
  ShieldCheck,
  LayoutDashboard,
  FolderLock,
  Users,
  Share2,
  ClipboardList,
  LogOut,
  RefreshCw,
} from "lucide-react";
import {
  ApiError,
  auditApi,
  authApi,
  documentsApi,
  sharingApi,
} from "./api/client";
import AuthView from "./components/AuthView";
import OverviewTab from "./components/OverviewTab";
import DocumentsTab from "./components/DocumentsTab";
import SharesTab from "./components/SharesTab";
import AuditTab from "./components/AuditTab";
import DocumentManageModal from "./components/DocumentManageModal";
import SecurePreviewModal from "./components/SecurePreviewModal";

const NAV_ITEMS = [
  { id: "overview", label: "Security Activity", icon: LayoutDashboard },
  { id: "mine", label: "My Documents", icon: FolderLock },
  { id: "shared", label: "Shared With Me", icon: Users },
  { id: "shares", label: "Active & Revoked Shares", icon: Share2 },
  { id: "audit", label: "Audit History", icon: ClipboardList },
];

export default function App() {
  const [user, setUser] = useState(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState("overview");

  const [myDocs, setMyDocs] = useState([]);
  const [sharedDocs, setSharedDocs] = useState([]);
  const [outgoingShares, setOutgoingShares] = useState([]);
  const [auditEvents, setAuditEvents] = useState([]);
  const [integrity, setIntegrity] = useState(null);
  const [activity, setActivity] = useState(null);
  const [globalError, setGlobalError] = useState("");

  const [previewDoc, setPreviewDoc] = useState(null);
  const [manageDoc, setManageDoc] = useState(null);

  const loadWorkspaceData = useCallback(async () => {
    setGlobalError("");
    try {
      const [mineRes, sharedRes, sharesRes, auditRes, actRes] =
        await Promise.all([
          documentsApi.listMine(),
          documentsApi.listSharedWithMe(),
          sharingApi.listOutgoing(),
          auditApi.listEvents({ limit: 120 }),
          auditApi.activity(),
        ]);
      setMyDocs(mineRes.items || []);
      setSharedDocs(sharedRes.items || []);
      setOutgoingShares(sharesRes.items || []);
      setAuditEvents(auditRes.items || []);
      setIntegrity(auditRes.integrity || null);
      setActivity(actRes || null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        return;
      }
      setGlobalError(err instanceof Error ? err.message : "Failed to load dashboard.");
    }
  }, []);

  const reloadAuditOnly = useCallback(async ({ action = "", outcome = "" } = {}) => {
    const auditRes = await auditApi.listEvents({ action, outcome, limit: 150 });
    setAuditEvents(auditRes.items || []);
    setIntegrity(auditRes.integrity || null);
  }, []);

  useEffect(() => {
    let active = true;
    async function bootstrap() {
      try {
        const currentUser = await authApi.me();
        if (active) setUser(currentUser);
      } catch {
        if (active) setUser(null);
      } finally {
        if (active) setCheckingAuth(false);
      }
    }
    bootstrap();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (user) {
      loadWorkspaceData();
    }
  }, [user, loadWorkspaceData]);

  async function handleLogout() {
    try {
      await authApi.logout();
    } finally {
      setUser(null);
      setMyDocs([]);
      setSharedDocs([]);
      setOutgoingShares([]);
      setAuditEvents([]);
      setIntegrity(null);
      setActivity(null);
    }
  }

  if (checkingAuth) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: "var(--navy-950)",
          color: "#e2e8f0",
        }}
      >
        Verifying session...
      </div>
    );
  }

  if (!user) {
    return <AuthView onAuthenticated={(u) => setUser(u)} />;
  }

  const activeShareCount = outgoingShares.filter((s) => s.status === "ACTIVE").length;
  const tabTitle =
    NAV_ITEMS.find((item) => item.id === activeTab)?.label || "TrustVault";

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Sidebar Navigation">
        <div>
          <div className="brand-mark">
            <span className="brand-badge">
              <ShieldCheck size={20} />
            </span>
            <span>TrustVault</span>
          </div>

          <nav className="nav-list">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              let count = null;
              if (item.id === "mine") count = myDocs.length;
              if (item.id === "shared") count = sharedDocs.length;
              if (item.id === "shares") count = activeShareCount;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
                  onClick={() => setActiveTab(item.id)}
                >
                  <span className="nav-btn-inner">
                    <Icon size={17} />
                    <span>{item.label}</span>
                  </span>
                  {count !== null && <span className="nav-count">{count}</span>}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className="user-pill">
            <div style={{ fontWeight: 700, color: "#ffffff" }}>{user.full_name}</div>
            <div style={{ fontSize: "0.78rem", color: "#94a3b8" }}>{user.email}</div>
            <div style={{ marginTop: 4 }}>
              <span className="badge badge-view">{user.role}</span>
            </div>
          </div>

          <button type="button" className="btn btn-secondary" onClick={handleLogout}>
            <LogOut size={15} /> Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <h1 className="topbar-title">{tabTitle}</h1>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={loadWorkspaceData}
            >
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
        </header>

        <main className="content">
          {globalError && (
            <div className="alert alert-error" role="alert">
              <span>{globalError}</span>
            </div>
          )}

          {activeTab === "overview" && (
            <OverviewTab
              myDocsCount={myDocs.length}
              sharedWithMeCount={sharedDocs.length}
              activeSharesCount={activeShareCount}
              activity={activity}
              integrity={integrity}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === "mine" && (
            <DocumentsTab
              mode="mine"
              documents={myDocs}
              onRefresh={loadWorkspaceData}
              onOpenPreview={setPreviewDoc}
              onOpenManage={setManageDoc}
            />
          )}

          {activeTab === "shared" && (
            <DocumentsTab
              mode="shared"
              documents={sharedDocs}
              onRefresh={loadWorkspaceData}
              onOpenPreview={setPreviewDoc}
              onOpenManage={setManageDoc}
            />
          )}

          {activeTab === "shares" && (
            <SharesTab shares={outgoingShares} onRefresh={loadWorkspaceData} />
          )}

          {activeTab === "audit" && (
            <AuditTab
              user={user}
              events={auditEvents}
              integrity={integrity}
              onReloadAudit={reloadAuditOnly}
            />
          )}
        </main>
      </div>

      {previewDoc && (
        <SecurePreviewModal
          doc={previewDoc}
          onClose={() => {
            setPreviewDoc(null);
            loadWorkspaceData();
          }}
        />
      )}

      {manageDoc && (
        <DocumentManageModal
          doc={manageDoc}
          onClose={() => setManageDoc(null)}
          onUpdated={loadWorkspaceData}
        />
      )}
    </div>
  );
}
