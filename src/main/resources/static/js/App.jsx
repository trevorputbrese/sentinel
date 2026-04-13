/**
 * App — root component for the Project Sentinel Command Center dashboard.
 *
 * Both the dashboard and audit log panels are always mounted; the inactive
 * tab is hidden with display:none so investigation state survives tab switches.
 */
function App() {
  const [selectedUserId, setSelectedUserId] = React.useState(null);
  const [selectedUserTier, setSelectedUserTier] = React.useState(null);
  const [stats, setStats] = React.useState({ total: 0, high: 0, med: 0, low: 0 });
  const [activeTab, setActiveTab] = React.useState('dashboard');
  const [auditCount, setAuditCount] = React.useState(0);

  const { SovereigntyPulse, RiskHeatmap, AgentReasoningFeed, AuditLog } = window;

  // Poll audit stats for the tab badge count
  React.useEffect(() => {
    function fetchAuditCount() {
      fetch('/api/audit/stats')
        .then(r => r.json())
        .then(data => setAuditCount(data.total || 0))
        .catch(() => {});
    }
    fetchAuditCount();
    const id = setInterval(fetchAuditCount, 30_000);
    return () => clearInterval(id);
  }, []);

  const handleReplayInvestigation = (employeeId) => {
    setActiveTab('dashboard');
    setSelectedUserId(employeeId);
  };

  return (
    <div className="dashboard">
      {/* ── Header ── */}
      <header className="dashboard-header">
        <div className="header-branding">
          <span className="header-logo">⬡</span>
          <div>
            <div className="header-title">PROJECT SENTINEL</div>
            <div className="header-subtitle">
              AI-Driven Insider Threat Program — Command Center
            </div>
          </div>
        </div>
        <div className="header-nav">
          <button
            className={`header-tab${activeTab === 'dashboard' ? ' header-tab-active' : ''}`}
            onClick={() => setActiveTab('dashboard')}
          >
            Dashboard
          </button>
          <button
            className={`header-tab${activeTab === 'audit' ? ' header-tab-active' : ''}`}
            onClick={() => setActiveTab('audit')}
          >
            Audit Log{auditCount > 0 ? ` (${auditCount})` : ''}
          </button>
        </div>
        <SovereigntyPulse />
      </header>

      {/* ── Dashboard tab (hidden when audit active) ── */}
      <div className="stats-bar" style={activeTab !== 'dashboard' ? { display: 'none' } : undefined}>
        <div className="stat-item">
          <span className="stat-label">Total Users</span>
          <span className="stat-value">{stats.total.toLocaleString()}</span>
        </div>
        <span className="stat-divider" />
        {stats.high > 0 && (
          <span className="stat-pill high">
            ● {stats.high.toLocaleString()} High Risk
          </span>
        )}
        {stats.med > 0 && (
          <span className="stat-pill med">
            ● {stats.med.toLocaleString()} Medium Risk
          </span>
        )}
        {stats.low > 0 && (
          <span className="stat-pill low">
            ● {stats.low.toLocaleString()} Low Risk
          </span>
        )}
      </div>
      <main className="dashboard-main" style={activeTab !== 'dashboard' ? { display: 'none' } : undefined}>
        <section className="panel left-panel">
          <RiskHeatmap
            onUserSelect={(id, tier) => { setSelectedUserId(id); setSelectedUserTier(tier || null); }}
            selectedUserId={selectedUserId}
            onStatsChange={setStats}
          />
        </section>
        <section className="panel right-panel">
          <AgentReasoningFeed key={selectedUserId} userId={selectedUserId} initialTier={selectedUserTier} onUserSelect={(id, tier) => { setSelectedUserId(id); setSelectedUserTier(tier || null); }} />
        </section>
      </main>

      {/* ── Audit Log tab (hidden when dashboard active) ── */}
      <div className="stats-bar" style={activeTab !== 'audit' ? { display: 'none' } : undefined} />
      <main
        className="dashboard-main audit-main"
        style={activeTab !== 'audit' ? { display: 'none' } : undefined}
      >
        <section className="panel audit-full-panel">
          <AuditLog onReplayInvestigation={handleReplayInvestigation} />
        </section>
      </main>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')).render(<App />);
