/**
 * AgentReasoningFeed — terminal-style live feed of the Spring AI agent's
 * tool-calling thought process for a selected user.
 *
 * Connects to GET /api/agent/reasoning-stream?userId={userId} via SSE.
 * Handles three event types from the backend:
 *   - "reasoning-step"         → appends one line to the log
 *   - "investigation-complete" → shows conclusion panel, closes stream
 *   - "error"                  → shows error state, closes stream
 *
 * Re-connects (resets state) whenever the userId prop changes.
 */
function AgentReasoningFeed({ userId }) {
  const [steps,      setSteps]      = React.useState([]);
  const [active,     setActive]     = React.useState(false);
  const [conclusion, setConclusion] = React.useState(null);
  const [finalScore, setFinalScore] = React.useState(null);
  const [streamErr,  setStreamErr]  = React.useState(null);
  const logRef = React.useRef(null);

  // Auto-scroll to latest step
  React.useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [steps]);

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

    // Catch network-level SSE failure (EventSource onerror)
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setActive(false);
      }
    };

    return () => es.close();
  }, [userId]);

  // ── Render: no user selected ────────────────────────────────────────────────
  if (!userId) {
    return (
      <div className="reasoning-feed empty">
        <div className="feed-empty-message">
          SELECT A USER FROM THE HEATMAP<br />TO BEGIN INVESTIGATION
        </div>
      </div>
    );
  }

  // ── Render: active / complete ───────────────────────────────────────────────
  return (
    <div className="reasoning-feed">
      <div className="feed-header">
        <span className="feed-title">AGENT REASONING FEED</span>
        <span className="feed-user">SUBJECT: {userId}</span>
        {active && (
          <span className="feed-status active">● INVESTIGATING</span>
        )}
        {!active && conclusion && (
          <span className="feed-status complete">■ COMPLETE</span>
        )}
        {streamErr && (
          <span className="feed-status" style={{ color: 'var(--red)', borderColor: 'var(--red-dim)' }}>
            ✕ ERROR
          </span>
        )}
      </div>

      <div className="feed-log" ref={logRef}>
        {steps.map((step, i) => (
          <div key={i} className="log-line">
            <span className="log-prefix">&gt;</span>
            <span className="log-text">{step}</span>
          </div>
        ))}

        {active && (
          <div className="log-line">
            <span className="log-prefix">&gt;</span>
            <span className="cursor-blink">█</span>
          </div>
        )}

        {streamErr && (
          <div className="log-line">
            <span className="log-prefix" style={{ color: 'var(--red)' }}>✕</span>
            <span className="log-text"  style={{ color: 'var(--red)' }}>{streamErr}</span>
          </div>
        )}
      </div>

      {conclusion && (
        <div className="feed-conclusion">
          <div className="conclusion-header">ASSESSMENT</div>
          {finalScore !== null && (
            <div className="conclusion-score" style={{ color: scoreColor(finalScore) }}>
              RISK SCORE: {(finalScore * 100).toFixed(1)}
            </div>
          )}
          <div className="conclusion-text">{conclusion}</div>
        </div>
      )}
    </div>
  );
}

function scoreColor(score) {
  if (score > 0.6) return 'var(--red)';
  if (score > 0.3) return 'var(--yellow)';
  return 'var(--terminal-green)';
}

window.AgentReasoningFeed = AgentReasoningFeed;
