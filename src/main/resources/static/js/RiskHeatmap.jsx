/**
 * RiskHeatmap — grid of user cards colour-coded by computed Rs risk score.
 *
 * Fetches GET /api/users/risk-scores on mount. Cards are sorted high-to-low
 * so the most critical subjects appear first. Clicking a card fires the
 * onUserSelect callback, which triggers AgentReasoningFeed for that user.
 *
 * Colour tiers (Rs expressed as 0–100):
 *   Red    Rs > 60  (score > 0.6)
 *   Yellow Rs 30–60 (score 0.3–0.6)
 *   Green  Rs < 30  (score < 0.3)
 *
 * Each card also shows:
 *   - Coloured dots for every active signal contribution
 *   - A "TERMINATED" badge when LdapEntry.endDate is non-null
 */
function RiskHeatmap({ onUserSelect, selectedUserId }) {
  const [scores,  setScores]  = React.useState([]);
  const [loading, setLoading] = React.useState(true);
  const [error,   setError]   = React.useState(null);

  React.useEffect(() => {
    fetch('/api/users/risk-scores')
      .then(r => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then(data => {
        setScores(data);
        setLoading(false);
      })
      .catch(err => {
        setError(err.message);
        setLoading(false);
      });
  }, []);

  if (loading) {
    return (
      <div className="heatmap loading">
        <span>LOADING RISK SCORES…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="heatmap error">
        <span>ERROR: {error}</span>
      </div>
    );
  }

  const sorted = [...scores].sort((a, b) => b.score - a.score);
  const high   = sorted.filter(s => s.score > 0.6).length;
  const medium = sorted.filter(s => s.score > 0.3 && s.score <= 0.6).length;

  return (
    <div className="heatmap">
      <div className="heatmap-header">
        <span className="heatmap-title">RISK HEATMAP</span>
        <span className="heatmap-count">
          {scores.length} USERS
          {high   > 0 && <span style={{ color: 'var(--red)',    marginLeft: 8 }}>● {high} HIGH</span>}
          {medium > 0 && <span style={{ color: 'var(--yellow)', marginLeft: 8 }}>● {medium} MED</span>}
        </span>
      </div>

      <div className="heatmap-grid">
        {sorted.map(score => {
          const tier     = riskTier(score.score);
          const selected = selectedUserId === score.userId;
          const signals  = Object.entries(score.signalContributions || {})
                             .filter(([, v]) => v > 0);

          return (
            <div
              key={score.userId}
              className={`user-card ${tier}${selected ? ' selected' : ''}`}
              onClick={() => onUserSelect(score.userId)}
              title={buildTooltip(score)}
            >
              <div className="card-user">{score.userId}</div>
              <div className="card-score">{Math.round(score.score * 100)}</div>

              <div className="card-signals">
                {signals.map(([key]) => (
                  <span
                    key={key}
                    className="signal-dot"
                    title={SIGNAL_LABELS[key] || key}
                  />
                ))}
              </div>

              {score.terminationPending && (
                <div className="terminated-badge">TERMINATED</div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function riskTier(score) {
  if (score > 0.6) return 'risk-high';
  if (score > 0.3) return 'risk-medium';
  return 'risk-low';
}

function buildTooltip(score) {
  const lines = [`User: ${score.userId}`, `Rs: ${(score.score * 100).toFixed(1)}`];
  Object.entries(score.signalContributions || {}).forEach(([k, v]) => {
    if (v > 0) lines.push(`${SIGNAL_LABELS[k] || k}: ${(v * 100).toFixed(0)}`);
  });
  return lines.join('\n');
}

const SIGNAL_LABELS = {
  usbActivity:              'USB Activity',
  afterHoursLogon:          'After-Hours Logon',
  largeFileTransfer:        'Large File Transfer',
  highExternalEmailRatio:   'High External Email',
  staticTerminationPending: 'Termination Pending',
  staticPipStatus:          'PIP Status',
};

window.RiskHeatmap = RiskHeatmap;
