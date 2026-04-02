/**
 * SovereigntyPulse — confirms all LLM inferencing is running on the local
 * VCF 9 Private AI cluster (EO 14110 compliance indicator).
 *
 * Polls GET /api/health/sovereignty every 30 seconds. Renders a pulsing
 * green dot + endpoint URL when sovereign, red dot when non-sovereign or
 * unreachable, and a dimmed dot while the initial check is in flight.
 */
function SovereigntyPulse() {
  const [state, setState] = React.useState({
    sovereign: null,     // null = checking, true = ok, false = violation
    llmEndpoint: '',
    model: '',
    checkedAt: null,
  });

  React.useEffect(() => {
    function check() {
      fetch('/api/health/sovereignty')
        .then(r => {
          if (!r.ok) throw new Error('HTTP ' + r.status);
          return r.json();
        })
        .then(data => setState({
          sovereign:   data.sovereign,
          llmEndpoint: data.llmEndpoint || '',
          model:       data.model || '',
          checkedAt:   data.checkedAt || null,
        }))
        .catch(() => setState(s => ({ ...s, sovereign: false, llmEndpoint: 'UNREACHABLE' })));
    }

    check();
    const id = setInterval(check, 30_000);
    return () => clearInterval(id);
  }, []);

  const tierClass =
    state.sovereign === null  ? ''              :
    state.sovereign           ? 'sovereign'     : 'non-sovereign';

  const label =
    state.sovereign === null  ? 'CHECKING…'                                       :
    state.sovereign           ? `SOVEREIGN  ·  ${state.llmEndpoint}`              :
                                `⚠ NON-SOVEREIGN  ·  ${state.llmEndpoint}`;

  return (
    <div className={`sovereignty-pulse ${tierClass}`} title={
      state.model ? `Model: ${state.model}` : 'Sovereignty status'
    }>
      <span className="pulse-dot" />
      <span>{label}</span>
    </div>
  );
}

// Expose globally so App.jsx can reference it after Babel evaluation
window.SovereigntyPulse = SovereigntyPulse;
