/**
 * SovereigntyPulse — confirms all LLM inferencing runs on the local
 * VCF 9 Private AI cluster. Displayed as a small status pill in the header.
 *
 * Polls GET /api/health/sovereignty every 30 seconds.
 */
function SovereigntyPulse() {
  const [state, setState] = React.useState({
    sovereign: null,   // null = checking, true = ok, false = violation
    llmEndpoint: '',
    model: '',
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
        }))
        .catch(() => setState(s => ({ ...s, sovereign: false, llmEndpoint: 'UNREACHABLE' })));
    }

    check();
    const id = setInterval(check, 30_000);
    return () => clearInterval(id);
  }, []);

  const tierClass =
    state.sovereign === null ? '' :
    state.sovereign          ? 'sovereign' : 'non-sovereign';

  const label =
    state.sovereign === null ? 'Checking…' :
    state.sovereign          ? 'SOVEREIGN'  : '⚠ NON-SOVEREIGN';

  const tooltip =
    state.sovereign === null ? 'Checking LLM sovereignty status…' :
    state.sovereign
      ? `Local endpoint: ${state.llmEndpoint}${state.model ? ' · ' + state.model : ''}`
      : `Non-sovereign endpoint detected: ${state.llmEndpoint}`;

  return (
    <div className={`sovereignty-pulse ${tierClass}`} title={tooltip}>
      <span className="pulse-dot" />
      <span>{label}</span>
    </div>
  );
}

window.SovereigntyPulse = SovereigntyPulse;
