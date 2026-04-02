/**
 * App — root component for the Project Sentinel Command Center dashboard.
 *
 * Layout:
 *   ┌─────────────────────────────────────────────────────────────────┐
 *   │  Header (dark navy, 60px)  ·  SovereigntyPulse (right)         │
 *   ├─────────────────────────────────────────────────────────────────┤
 *   │  Stats bar (48px): Total · High Risk · Med Risk · Low Risk     │
 *   ├──────────────────────────────┬──────────────────────────────────┤
 *   │  Risk Table (3fr)            │  Investigation Panel (2fr)       │
 *   │  sortable, paginated         │  activated on row click          │
 *   └──────────────────────────────┴──────────────────────────────────┘
 */
function App() {
  const [selectedUserId, setSelectedUserId] = React.useState(null);
  const [stats, setStats] = React.useState({ total: 0, high: 0, med: 0, low: 0 });

  const { SovereigntyPulse, RiskHeatmap, AgentReasoningFeed } = window;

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
        <SovereigntyPulse />
      </header>

      {/* ── Stats bar ── */}
      <div className="stats-bar">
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

      {/* ── Main ── */}
      <main className="dashboard-main">
        <section className="panel left-panel">
          <RiskHeatmap
            onUserSelect={setSelectedUserId}
            selectedUserId={selectedUserId}
            onStatsChange={setStats}
          />
        </section>
        <section className="panel right-panel">
          <AgentReasoningFeed userId={selectedUserId} />
        </section>
      </main>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')).render(<App />);
