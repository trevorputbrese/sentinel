/**
 * App — root component for the Project Sentinel Command Center dashboard.
 *
 * Layout:
 *   Header  ┌────────────────────────┬──────────────────────────────────┐
 *   (52px)  │  SovereigntyPulse (top-right, inside header)              │
 *           ├────────────────────────┬──────────────────────────────────┤
 *   Main    │  RiskHeatmap           │  AgentReasoningFeed              │
 *   (1fr)   │  (left panel)          │  (right panel, activated on      │
 *           │                        │   user card click)               │
 *           └────────────────────────┴──────────────────────────────────┘
 *
 * State: selectedUserId is lifted here so both panels can share it —
 * RiskHeatmap writes it via onUserSelect, AgentReasoningFeed reads it.
 */
function App() {
  const [selectedUserId, setSelectedUserId] = React.useState(null);

  // Destructure from window — set by each component file after Babel evaluation
  const { SovereigntyPulse, RiskHeatmap, AgentReasoningFeed } = window;

  return (
    <div className="dashboard">
      <header className="dashboard-header">
        <div className="header-branding">
          <span className="header-logo">⬡</span>
          <span className="header-title">PROJECT SENTINEL</span>
          <span className="header-subtitle">
            AI-DRIVEN INSIDER THREAT PROGRAM — COMMAND CENTER
          </span>
        </div>
        <SovereigntyPulse />
      </header>

      <main className="dashboard-main">
        <section className="panel left-panel">
          <RiskHeatmap
            onUserSelect={setSelectedUserId}
            selectedUserId={selectedUserId}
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
