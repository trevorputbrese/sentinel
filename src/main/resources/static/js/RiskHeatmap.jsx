/**
 * RiskHeatmap — sortable, paginated data table of users ranked by Rs risk score.
 *
 * Fetches GET /api/users/risk-scores on mount.
 * Columns: Rank, User ID, Department, Risk Score, Risk Level, Contributing Factors, Actions
 * Clicking "Investigate" fires onUserSelect, which activates AgentReasoningFeed.
 * Calls onStatsChange({ total, high, med, low }) after data loads so the stats
 * bar in App can display aggregate counts.
 *
 * Risk tiers (Rs as 0–1):
 *   High   Rs > 0.60  (#dc2626)
 *   Med    Rs 0.30–0.60  (#d97706)
 *   Low    Rs < 0.30  (#16a34a)
 */

const ROWS_PER_PAGE = 50;

const SIGNAL_LABELS = {
  filesBurned:      'Files Burned to Media',
  afterHoursAccess: 'After-Hours Access',
  travelRisk:       'Travel Risk',
  personalRiskFlag: 'Personal Risk Factor',
};

const SIGNAL_SHORT = {
  filesBurned:      'Files Burned',
  afterHoursAccess: 'After-Hours',
  travelRisk:       'Travel Risk',
  personalRiskFlag: 'Personal Risk',
};

// Maps backend tier string ("HIGH"/"MEDIUM"/"LOW") to CSS class key ('high'/'med'/'low')
function normalizeTier(t) {
  if (!t) return 'low';
  const u = (typeof t === 'string' ? t : '').toUpperCase();
  return u === 'HIGH' ? 'high' : u === 'MEDIUM' ? 'med' : 'low';
}

function tierLabel(t) {
  return t === 'high' ? 'High' : t === 'med' ? 'Med' : 'Low';
}

// ── Pagination helpers ────────────────────────────────────────────────────────

function buildPageWindows(current, total) {
  // Returns array of page numbers (0-based) and null for ellipsis
  if (total <= 9) return Array.from({ length: total }, (_, i) => i);
  const pages = [];
  const addPage = p => { if (!pages.includes(p)) pages.push(p); };
  addPage(0);
  for (let i = Math.max(1, current - 2); i <= Math.min(total - 2, current + 2); i++) {
    addPage(i);
  }
  addPage(total - 1);
  // Insert nulls for gaps
  const result = [];
  let prev = -1;
  for (const p of pages.sort((a, b) => a - b)) {
    if (prev !== -1 && p - prev > 1) result.push(null);
    result.push(p);
    prev = p;
  }
  return result;
}

// ── Sort header cell ──────────────────────────────────────────────────────────

function SortTh({ col, label, sortCol, sortDir, onSort, className = '', style }) {
  const active = sortCol === col;
  const icon = active ? (sortDir === 'asc' ? '↑' : '↓') : '⇅';
  return (
    <th
      className={`th-sortable${active ? ' th-active' : ''} ${className}`}
      style={style}
      onClick={() => onSort(col)}
    >
      <span className="th-sort-wrap">
        {label} <span className="sort-icon">{icon}</span>
      </span>
    </th>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

function RiskHeatmap({ onUserSelect, selectedUserId, onStatsChange }) {
  const [scores,  setScores]  = React.useState([]);
  const [loading, setLoading] = React.useState(true);
  const [error,   setError]   = React.useState(null);
  const [sortCol, setSortCol] = React.useState('score');
  const [sortDir, setSortDir] = React.useState('desc');
  const [page,    setPage]    = React.useState(0);

  React.useEffect(() => {
    fetch('/api/users/risk-scores')
      .then(r => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then(data => {
        setScores(data);
        setLoading(false);
        if (onStatsChange) {
          onStatsChange({
            total: data.length,
            high:  data.filter(s => s.tier === 'HIGH').length,
            med:   data.filter(s => s.tier === 'MEDIUM').length,
            low:   data.filter(s => s.tier === 'LOW').length,
          });
        }
      })
      .catch(err => {
        setError(err.message);
        setLoading(false);
      });
  }, []);

  // Reset to page 0 when sort changes
  const handleSort = React.useCallback(col => {
    setSortCol(prev => {
      if (prev === col) {
        setSortDir(d => d === 'asc' ? 'desc' : 'asc');
      } else {
        setSortDir(col === 'score' ? 'desc' : 'asc');
      }
      return col;
    });
    setPage(0);
  }, []);

  const sorted = React.useMemo(() => {
    return [...scores].sort((a, b) => {
      if (sortCol === 'score') {
        return sortDir === 'asc' ? a.score - b.score : b.score - a.score;
      }
      if (sortCol === 'userId') {
        const an = parseInt(a.userId, 10), bn = parseInt(b.userId, 10);
        return sortDir === 'asc' ? an - bn : bn - an;
      }
      if (sortCol === 'department') {
        const as = (a.department || '').toLowerCase();
        const bs = (b.department || '').toLowerCase();
        return sortDir === 'asc' ? as.localeCompare(bs) : bs.localeCompare(as);
      }
      return 0;
    });
  }, [scores, sortCol, sortDir]);

  const totalPages  = Math.ceil(sorted.length / ROWS_PER_PAGE);
  const pageRows    = sorted.slice(page * ROWS_PER_PAGE, (page + 1) * ROWS_PER_PAGE);
  const rankOffset  = page * ROWS_PER_PAGE; // rank is position in the sorted list, not just page

  // ── Loading state ──
  if (loading) {
    return (
      <div className="risk-table-panel">
        <div className="table-state">
          <div className="state-spinner" />
          <span>Loading risk scores…</span>
        </div>
      </div>
    );
  }

  // ── Error state ──
  if (error) {
    return (
      <div className="risk-table-panel">
        <div className="table-state state-error">
          <span>Failed to load: {error}</span>
        </div>
      </div>
    );
  }

  const sortProps = { sortCol, sortDir, onSort: handleSort };

  return (
    <div className="risk-table-panel">
      {/* Toolbar */}
      <div className="panel-toolbar">
        <div>
          <div className="panel-title">User Risk Assessment</div>
          <div className="panel-subtitle">
            Showing {rankOffset + 1}–{Math.min(rankOffset + ROWS_PER_PAGE, sorted.length)} of {sorted.length.toLocaleString()} users
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="table-scroll-wrap">
        <table className="risk-table">
          <thead>
            <tr>
              <th className="th-center" style={{ width: 44 }}>#</th>
              <SortTh col="userId"     label="User ID"     {...sortProps} />
              <SortTh col="department" label="Department"  {...sortProps} />
              <SortTh col="score"      label="Risk Score"  {...sortProps} />
              <th>Risk Level</th>
              <th>Contributing Factors</th>
              <th style={{ width: 108 }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {pageRows.map((score, idx) => {
              const tier     = normalizeTier(score.tier);
              const selected = selectedUserId === score.userId;
              const signals  = Object.entries(score.signalContributions || {});
              const rank     = rankOffset + idx + 1;

              return (
                <tr
                  key={score.userId}
                  className={selected ? 'row-selected' : ''}
                  onClick={() => onUserSelect(score.userId, score.tier)}
                >
                  <td className="td-rank">{rank}</td>
                  <td className="td-userid">{score.userId}</td>
                  <td className="td-dept" title={score.department || '—'}>
                    {score.department || '—'}
                  </td>
                  <td className={`td-score score-${tier}`}>
                    {Math.round(score.score * 100)}
                  </td>
                  <td>
                    <span className={`risk-badge badge-${tier}`}>
                      <span className="badge-dot" />
                      {tierLabel(tier)}
                    </span>
                  </td>
                  <td>
                    <div className="signal-tags">
                      {signals.map(([key, val]) => (
                        <span
                          key={key}
                          className={`signal-tag${val > 0 ? ' sig-active' : ''}`}
                          title={SIGNAL_LABELS[key] || key}
                        >
                          {SIGNAL_SHORT[key] || key}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <button
                      className={`btn-investigate${selected ? ' btn-active' : ''}`}
                      onClick={e => { e.stopPropagation(); onUserSelect(score.userId, score.tier); }}
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="pagination-bar">
          <span className="page-info">
            Page {page + 1} of {totalPages.toLocaleString()}
          </span>
          <div className="page-buttons">
            <button
              className="page-btn"
              onClick={() => setPage(p => p - 1)}
              disabled={page === 0}
            >
              ‹ Prev
            </button>
            {buildPageWindows(page, totalPages).map((p, i) =>
              p === null ? (
                <span key={`ellipsis-${i}`} className="page-ellipsis">…</span>
              ) : (
                <button
                  key={p}
                  className={`page-btn${p === page ? ' page-current' : ''}`}
                  onClick={() => setPage(p)}
                >
                  {p + 1}
                </button>
              )
            )}
            <button
              className="page-btn"
              onClick={() => setPage(p => p + 1)}
              disabled={page === totalPages - 1}
            >
              Next ›
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

window.RiskHeatmap = RiskHeatmap;
