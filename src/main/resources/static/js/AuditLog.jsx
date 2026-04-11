/**
 * AuditLog — Investigation audit trail panel for M-25-21 compliance.
 *
 * Fetches GET /api/audit/investigations and GET /api/audit/stats.
 * Renders a stats header row, sortable table, export button, and compliance footer.
 * Clicking a row calls onReplayInvestigation(employeeId) to switch back to the
 * main dashboard and re-run that employee's investigation.
 */

const TOOL_LABELS = {
  PROFILE: 'Profile',
  PHYSICAL_ACCESS: 'Physical',
  NETWORK: 'Network',
  EXFILTRATION: 'Exfiltration',
  COMMUNICATIONS: 'Comms',
  BEHAVIORAL: 'Behavioral',
  RISK_SCORE: 'Score',
  FALLBACK: 'Fallback',
};

function formatToolSequence(tools) {
  if (!tools || tools.length === 0) return '—';
  return tools.map(t => TOOL_LABELS[t] || t).join(' → ');
}

function formatTimestamp(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString(undefined, {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function tierClass(tier) {
  if (!tier) return 'low';
  const u = tier.toUpperCase();
  return u === 'HIGH' ? 'high' : u === 'MEDIUM' ? 'med' : 'low';
}

function recClass(rec) {
  if (!rec) return '';
  if (rec === 'ESCALATE_TO_CISO') return 'rec-escalate';
  if (rec === 'REVIEW') return 'rec-review';
  return 'rec-monitor';
}

function recLabel(rec) {
  if (rec === 'ESCALATE_TO_CISO') return 'ESCALATE';
  if (rec === 'REVIEW') return 'REVIEW';
  return 'MONITOR';
}

function AuditLog({ onReplayInvestigation }) {
  const [entries, setEntries] = React.useState([]);
  const [stats, setStats] = React.useState({ total: 0, highCount: 0, escalationCount: 0 });
  const [loading, setLoading] = React.useState(true);

  const fetchData = React.useCallback(() => {
    Promise.all([
      fetch('/api/audit/investigations').then(r => r.json()),
      fetch('/api/audit/stats').then(r => r.json()),
    ])
      .then(([inv, st]) => {
        setEntries(inv);
        setStats(st);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    fetchData();
    const id = setInterval(fetchData, 30_000);
    return () => clearInterval(id);
  }, [fetchData]);

  const handleExport = () => {
    window.location.href = '/api/audit/export';
  };

  if (loading) {
    return (
      <div className="audit-panel">
        <div className="table-state">
          <div className="state-spinner" />
          <span>Loading audit log…</span>
        </div>
      </div>
    );
  }

  return (
    <div className="audit-panel">
      {/* Stats row */}
      <div className="audit-stats-row">
        <div className="audit-stat">
          Total Investigations: <strong>{stats.total}</strong>
        </div>
        <span className="audit-stat-sep">|</span>
        <div className="audit-stat">
          <span className="audit-dot-high">●</span> HIGH: <strong>{stats.highCount}</strong>
        </div>
        <span className="audit-stat-sep">|</span>
        <div className="audit-stat">
          <span className="audit-dot-escalate">⚠️</span> CISO Escalations: <strong>{stats.escalationCount}</strong>
        </div>
        <div className="audit-export-wrap">
          <button className="btn-export" onClick={handleExport}>Export CSV</button>
        </div>
      </div>

      {/* Table */}
      <div className="table-scroll-wrap">
        {entries.length === 0 ? (
          <div className="audit-empty">
            <span className="inv-empty-icon">📋</span>
            <div className="inv-empty-title">No Investigations Logged</div>
            <div className="inv-empty-body">
              Run an investigation from the Risk Table to populate the audit trail.
            </div>
          </div>
        ) : (
          <table className="risk-table audit-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Employee</th>
                <th>Dept</th>
                <th>Tier</th>
                <th>Score</th>
                <th>Percentile</th>
                <th>Recommendation</th>
                <th>Case ID</th>
                <th>ServiceNow</th>
                <th>Pattern</th>
                <th>Similar Cases</th>
                <th>Tools Called</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(e => (
                <tr
                  key={e.id}
                  className="audit-row"
                  onClick={() => onReplayInvestigation && onReplayInvestigation(e.employeeId)}
                  title="Click to re-investigate this employee"
                >
                  <td className="td-ts">{formatTimestamp(e.investigatedAt)}</td>
                  <td className="td-userid">{e.employeeId}</td>
                  <td className="td-dept" title={e.department || '—'}>{e.department || '—'}</td>
                  <td>
                    <span className={`risk-badge badge-${tierClass(e.anomalyTier)}`}>
                      <span className="badge-dot" />
                      {e.anomalyTier}
                    </span>
                  </td>
                  <td className={`td-score score-${tierClass(e.anomalyTier)}`}>
                    {Math.round(e.anomalyScore * 100)}
                  </td>
                  <td>{e.anomalyPercentile.toFixed(1)}</td>
                  <td>
                    <span className={`rec-badge ${recClass(e.llmRecommendation)}`}>
                      {recLabel(e.llmRecommendation)}
                    </span>
                  </td>
                  <td>
                    {e.caseId
                      ? <span className="case-badge">{e.caseId}</span>
                      : <span className="case-none">—</span>
                    }
                  </td>
                  <td>
                    {e.serviceNowIncidentNumber
                      ? <span className="case-badge">{e.serviceNowIncidentNumber}</span>
                      : <span className="case-none">—</span>
                    }
                  </td>
                  <td>
                    <span className={`pattern-badge pattern-${(e.investigationPattern || '').toLowerCase()}`}>
                      {e.investigationPattern}
                    </span>
                  </td>
                  <td>
                    {e.similarEmployeeIds && e.similarEmployeeIds.length > 0
                      ? <span className="case-badge">{e.similarEmployeeIds.length}</span>
                      : <span className="case-none">—</span>
                    }
                  </td>
                  <td className="td-tools" title={formatToolSequence(e.toolCallSequence)}>
                    {formatToolSequence(e.toolCallSequence)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* M-25-21 compliance footer */}
      <div className="audit-compliance-footer">
        <em>All investigations logged per OMB M-25-21 high-impact AI audit requirements</em>
      </div>
    </div>
  );
}

window.AuditLog = AuditLog;
