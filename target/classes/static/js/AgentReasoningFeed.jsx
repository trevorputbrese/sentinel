/**
 * AgentReasoningFeed — Investigation Panel showing the Spring AI agent's
 * reasoning steps as a clean numbered list.
 *
 * Connects to GET /api/agent/reasoning-stream?userId={userId} via SSE.
 * Event types handled:
 *   - "reasoning-step"         → appends a numbered step to the list
 *   - "investigation-complete" → shows conclusion card, closes stream
 *   - "error"                  → shows error step, closes stream
 *
 * Re-connects whenever the userId prop changes.
 */
function AgentReasoningFeed({ userId }) {
  const [steps,      setSteps]      = React.useState([]);
  const [active,     setActive]     = React.useState(false);
  const [conclusion, setConclusion] = React.useState(null);
  const [finalScore, setFinalScore] = React.useState(null);
  const [streamErr,  setStreamErr]  = React.useState(null);
  const stepsEndRef = React.useRef(null);

  // Auto-scroll to latest step
  React.useEffect(() => {
    if (stepsEndRef.current) {
      stepsEndRef.current.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }, [steps, active]);

  // Connect / reconnect whenever userId changes
  React.useEffect(() => {
    if (!userId) return;

    setSteps([]);
    setConclusion(null);
    setFinalScore(null);
    setStreamErr(null);
    setActive(true);

    const url = '/api/agent/reasoning-stream?userId=' + encodeURIComponent(userId);
    const es = new EventSource(url);

    es.addEventListener('reasoning-step', e => {
      setSteps(prev => [...prev, e.data]);
    });

    es.addEventListener('investigation-complete', e => {
      try {
        const data = JSON.parse(e.data);
        setConclusion(data.conclusion || '');
        setFinalScore(typeof data.riskScore === 'number' ? data.riskScore : null);
      } catch (_) {
        setConclusion(e.data);
      }
      setActive(false);
      es.close();
    });

    es.addEventListener('error', e => {
      let msg = 'Stream error';
      try { msg = JSON.parse(e.data).message || msg; } catch (_) {}
      setStreamErr(msg);
      setActive(false);
      es.close();
    });

    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setActive(false);
      }
    };

    return () => es.close();
  }, [userId]);

  // ── Empty state ──
  if (!userId) {
    return (
      <div className="investigation-panel panel-empty">
        <div className="inv-empty-state">
          <span className="inv-empty-icon">🔍</span>
          <div className="inv-empty-title">No Investigation Active</div>
          <div className="inv-empty-body">
            Click <strong>Investigate</strong> on any user in the table
            to run an AI-powered threat assessment.
          </div>
        </div>
      </div>
    );
  }

  const statusClass  = active      ? 'status-active'   :
                       streamErr   ? 'status-error'     : 'status-complete';
  const statusLabel  = active      ? 'Investigating…'  :
                       streamErr   ? 'Error'            : 'Complete';

  const tier         = finalScore !== null ? riskTierInv(finalScore) : null;

  return (
    <div className="investigation-panel">
      {/* Panel header */}
      <div className="inv-header">
        <div className="inv-header-left">
          <div className="inv-title">Investigation Report</div>
          <div className="inv-subject-row">
            <span className="inv-subject-label">Subject:</span>
            <span className="inv-subject-id">{userId}</span>
            {finalScore !== null && (
              <span className={`risk-badge badge-${tier}`}>
                <span className="badge-dot" />
                {tierLabelInv(finalScore)}
              </span>
            )}
          </div>
        </div>
        <div className={`inv-status ${statusClass}`}>
          <span className="inv-status-dot" />
          {statusLabel}
        </div>
      </div>

      {/* Step list */}
      <div className="inv-steps-wrap">
        <div className="steps-list">
          {steps.map((step, i) => (
            <div key={i} className="step-item">
              <div className="step-track">
                <div className="step-circle">{i + 1}</div>
              </div>
              <div className="step-body">
                <p className="step-text">{step}</p>
              </div>
            </div>
          ))}

          {/* Spinner step while active */}
          {active && (
            <div className="step-item">
              <div className="step-track">
                <div className="step-spinner-circle">
                  <div className="spinner" />
                </div>
              </div>
              <div className="step-body">
                <p className="step-thinking">Analyzing…</p>
              </div>
            </div>
          )}

          {/* Error step */}
          {streamErr && (
            <div className="step-item step-error">
              <div className="step-track">
                <div className="step-circle" style={{ background: 'var(--risk-high)' }}>✕</div>
              </div>
              <div className="step-body">
                <p className="step-text" style={{ color: 'var(--risk-high)' }}>{streamErr}</p>
              </div>
            </div>
          )}

          <div ref={stepsEndRef} />
        </div>
      </div>

      {/* Conclusion card */}
      {conclusion && (
        <div className="inv-conclusion">
          <div className="conclusion-label">Assessment</div>
          {finalScore !== null && (
            <div className="conclusion-score-row">
              <span className={`conclusion-score-value score-${tier}`}>
                {Math.round(finalScore * 100)}
              </span>
              <span className={`risk-badge badge-${tier}`}>
                <span className="badge-dot" />
                {tierLabelInv(finalScore)} Risk
              </span>
            </div>
          )}
          <div className="conclusion-body">{conclusion}</div>
        </div>
      )}
    </div>
  );
}

function riskTierInv(score) {
  if (score > 0.6) return 'high';
  if (score > 0.3) return 'med';
  return 'low';
}

function tierLabelInv(score) {
  if (score > 0.6) return 'High';
  if (score > 0.3) return 'Med';
  return 'Low';
}

window.AgentReasoningFeed = AgentReasoningFeed;
