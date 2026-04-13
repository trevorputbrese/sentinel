/**
 * AgentReasoningFeed — structured Investigation Panel.
 *
 * Parses the raw step strings emitted by the backend (e.g. "[PROFILE] Profile — dept: X | ...")
 * and renders each as a styled category card with a 2-column key-value grid.
 * The RISK_SCORE step is rendered as a card with labeled progress bars.
 * The investigation-complete conclusion is rendered as an Assessment card with
 * a risk-coloured "Recommended Action" callout box.
 *
 * No backend / API changes — all formatting is client-side parse-and-display.
 */

// ── Category metadata ──────────────────────────────────────────────────────────
const CAT_META = {
  PROFILE: {
    label: 'Profile', icon: '👤', color: '#2563eb', bg: '#eff6ff',
    keys: ['department','position','seniority_years','contractor','anomaly_tier'],
  },
  PHYSICAL_ACCESS: {
    label: 'Physical Access', icon: '🏢', color: '#d97706', bg: '#fffbeb',
    keys: ['badge_swipes_outlier','after_hours_pacs_score','impossible_travel_flag'],
  },
  NETWORK: {
    label: 'Network', icon: '🌐', color: '#7c3aed', bg: '#f5f3ff',
    keys: ['vpn_anomaly_score','after_hours_network_score'],
  },
  EXFILTRATION: {
    label: 'Exfiltration Indicators', icon: '⚠️', color: '#dc2626', bg: '#fef2f2',
    keys: ['usb_exfiltration_score','file_movement_outlier','cloud_upload_outlier'],
  },
  COMMUNICATIONS: {
    label: 'Communications', icon: '📡', color: '#0891b2', bg: '#ecfeff',
    keys: ['comms_volume_delta','external_comms_ratio'],
  },
  BEHAVIORAL: {
    label: 'Behavioral', icon: '🧠', color: '#ea580c', bg: '#fff7ed',
    keys: ['sentiment_trend','clearance_anomaly_flag'],
  },
  RISK_SCORE: {
    label: 'Risk Score', icon: '📊', color: '#374151', bg: '#f9fafb', keys: [],
  },
};

const KV_LABELS = {
  // Profile
  department:              'Department',
  position:                'Position',
  seniority_years:         'Seniority',
  contractor:              'Employment',
  anomaly_tier:            'Anomaly Tier',
  // Physical Access
  badge_swipes_outlier:    'Badge Swipes Outlier',
  after_hours_pacs_score:  'After-Hours PACS Score',
  impossible_travel_flag:  'Impossible Travel',
  // Network
  vpn_anomaly_score:       'VPN Anomaly Score',
  after_hours_network_score: 'After-Hours Network Score',
  // Exfiltration
  usb_exfiltration_score:  'USB Exfiltration Score',
  file_movement_outlier:   'File Movement Outlier',
  cloud_upload_outlier:    'Cloud Upload Outlier',
  // Communications
  comms_volume_delta:      'Comms Volume Delta',
  external_comms_ratio:    'External Comms Ratio',
  // Behavioral
  sentiment_trend:         'Sentiment Trend',
  clearance_anomaly_flag:  'Clearance Anomaly',
};

// Keys whose "true" value indicates a risk signal (shown in amber)
const RISK_BOOL_KEYS = new Set([
  'impossible_travel_flag','clearance_anomaly_flag','contractor',
]);

// Max weight per signal — mirrors application.yml values, used only for bar display
const SIGNAL_MAX = {
  filesBurned: 0.30, afterHoursAccess: 0.25, travelRisk: 0.25, personalRiskFlag: 0.20,
};

const SIGNAL_LABELS = {
  filesBurned: 'Files Burned',  afterHoursAccess: 'After-Hours Access',
  travelRisk:  'Travel Risk',   personalRiskFlag: 'Personal Risk',
};

// ── Parsers ────────────────────────────────────────────────────────────────────

function parseStep(raw) {
  const m = raw.match(/^\[([A-Z_]+)\]/);
  if (!m) return null;
  const category = m[1];
  const content  = raw.slice(m[0].length).trim();
  if (category === 'RISK_SCORE') return { category, data: parseRiskScore(content) };
  return { category, data: parsePipeKV(content) };
}

// "Profile — id: 42 | dept: X | ..." → { dept: 'X', ... }  (id is always skipped)
function parsePipeKV(text) {
  const result   = {};
  const afterDash = text.replace(/^.*?—\s*/, '');
  afterDash.split('|').forEach(pair => {
    const ci = pair.indexOf(':');
    if (ci < 0) return;
    const key = pair.slice(0, ci).trim();
    const val = pair.slice(ci + 1).trim();
    if (key && key !== 'id') result[key] = val;
  });
  return result;
}

// "RiskScore[user=42, ..., score=0.25, percentile=98.9, tier=HIGH, ..., signals={k=v, ...}]"
function parseRiskScore(text) {
  const sm = text.match(/score=([0-9.]+)/);
  const pm = text.match(/percentile=([0-9.]+)/);
  const tm = text.match(/\btier=([A-Z]+)/);
  const score      = sm ? parseFloat(sm[1]) : 0;
  const percentile = pm ? parseFloat(pm[1]) : undefined;
  const tier       = tm ? tm[1] : undefined;
  const signals = {};
  const gm = text.match(/signals=\{([^}]+)\}/);
  if (gm) {
    gm[1].split(',').forEach(p => {
      const [k, v] = p.trim().split('=');
      if (k && v !== undefined) signals[k.trim()] = parseFloat(v.trim());
    });
  }
  return { score, percentile, tier, signals };
}

// Maps backend tier string ("HIGH"/"MEDIUM"/"LOW") to CSS class key ('high'/'med'/'low')
function normalizeTier(t) {
  if (!t) return null;
  const u = (typeof t === 'string' ? t : '').toUpperCase();
  return u === 'HIGH' ? 'high' : u === 'MEDIUM' ? 'med' : u === 'LOW' ? 'low' : null;
}

// Splits "**bold** text" into React nodes with <strong> where needed
function renderBoldMarkdown(text) {
  if (!text || !text.includes('**')) return text;
  return text.split(/\*\*(.+?)\*\*/g).map((part, i) =>
    i % 2 === 1 ? <strong key={i}>{part}</strong> : part
  );
}

// Splits narrative into paragraphs at topic-sentence boundaries
function splitIntoParagraphs(text) {
  if (!text) return [];
  const parts = text
    .split(/(?<=[.!?]\s{1,2})(?=(?:The\s+\w+\s+domain|Further\b|While\b|The\s+final\b|Given\b))/g)
    .map(s => s.trim())
    .filter(Boolean);
  return parts.length > 1 ? parts : [text.trim()];
}

// Splits conclusion text into { body, action }
function parseConclusion(text) {
  if (!text) return { body: '', action: '' };
  let cleaned = text
    .replace(/^Rule-based assessment[^\n]*\n*/im, '')
    .replace(/^Risk classification:[^\n]*\n*/im, '')
    .trim();

  // Prefer explicit "Recommended action:" label
  const labelMatch = cleaned.match(/Recommended action:\s*(.+)/i);
  let action = '';
  if (labelMatch) {
    action = labelMatch[1].trim();
    cleaned = cleaned.replace(/Recommended action:.*$/im, '').trim();
  } else {
    // Fall back to detecting any sentence containing recommend/escalat
    const sentences = cleaned.match(/[^.!?]+[.!?]+/g) || [];
    const idx = sentences.findIndex(s => /recommend|escalat/i.test(s));
    if (idx >= 0) {
      action = sentences[idx].trim();
      cleaned = cleaned.replace(action, '').trim();
    }
  }
  return { body: cleaned, action };
}

// ── Helpers ────────────────────────────────────────────────────────────────────

function riskTier(score) {
  if (score > 0.6) return 'high';
  if (score > 0.3) return 'med';
  return 'low';
}
function tierLabel(tier) {
  return tier === 'high' ? 'High' : tier === 'med' ? 'Med' : 'Low';
}

function formatValue(key, val) {
  if (key === 'contractor') {
    const isContractor = val === 'true' || val === true;
    return isContractor
      ? <span className="kv-bool kv-bool-flag">Contractor</span>
      : 'Staff';
  }
  if (key === 'seniority_years') return parseFloat(val || 0).toFixed(0) + ' yrs';
  if (key === 'anomaly_tier') {
    const t = (val || '').toUpperCase();
    const cls = t === 'HIGH' ? 'kv-bool-flag' : t === 'MEDIUM' ? 'kv-bool-warn' : 'kv-bool-clear';
    return <span className={`kv-bool ${cls}`}>● {val}</span>;
  }
  if (RISK_BOOL_KEYS.has(key)) {
    const yes = val === 'true' || val === true;
    return yes
      ? <span className="kv-bool kv-bool-flag">● Yes</span>
      : <span className="kv-bool kv-bool-clear">No</span>;
  }
  // Numeric score fields — show as decimal
  if (key.endsWith('_score') || key.endsWith('_outlier') || key.endsWith('_ratio') || key.endsWith('_delta') || key.endsWith('_trend')) {
    const n = parseFloat(val);
    return isNaN(n) ? (val || '—') : n.toFixed(3);
  }
  return val || '—';
}

// ── Card sub-components ────────────────────────────────────────────────────────

function CategoryCard({ category, data }) {
  const meta = CAT_META[category];
  if (!meta) return null;
  const keys = meta.keys.filter(k => k in data);
  return (
    <div className="inv-card" style={{ borderLeftColor: meta.color }}>
      <div className="inv-card-header" style={{ background: meta.bg }}>
        <span className="inv-card-icon">{meta.icon}</span>
        <span className="inv-card-label" style={{ color: meta.color }}>{meta.label}</span>
      </div>
      <div className="inv-card-body">
        <div className="inv-kv-grid">
          {keys.map(k => (
            <div key={k} className="kv-item">
              <span className="kv-key">{KV_LABELS[k] || k}</span>
              <span className="kv-val">{formatValue(k, data[k])}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function RiskScoreCard({ data, tier, score }) {
  const meta         = CAT_META.RISK_SCORE;
  const displayScore = score !== null && score !== undefined ? score : (data?.score ?? 0);
  const displayTier  = tier || riskTier(displayScore);
  const scoreInt     = Math.round(displayScore * 100);

  const scoreColor = displayTier === 'high' ? 'var(--risk-high)'
                   : displayTier === 'med'  ? 'var(--risk-med)'
                   : 'var(--risk-low)';
  const barColor   = displayTier === 'high' ? '#dc2626'
                   : displayTier === 'med'  ? '#d97706'
                   : '#16a34a';

  return (
    <div className="inv-card" style={{ borderLeftColor: meta.color }}>
      <div className="inv-card-header" style={{ background: meta.bg }}>
        <span className="inv-card-icon">{meta.icon}</span>
        <span className="inv-card-label" style={{ color: meta.color }}>{meta.label}</span>
      </div>
      <div className="inv-card-body">
        {/* Score display */}
        <div className="inv-rs-score-row">
          <span className="inv-rs-number" style={{ color: scoreColor }}>{scoreInt}</span>
          <div>
            <div className="inv-rs-sublabel">/ 100  ·  Risk Score</div>
            <span className={`risk-badge badge-${displayTier}`} style={{ marginTop: 6, display: 'inline-flex' }}>
              <span className="badge-dot" />{tierLabel(displayTier)} Risk
            </span>
          </div>
        </div>

        {/* Signal progress bars */}
        <div className="signal-bars">
          {Object.entries(SIGNAL_MAX).map(([key, maxW]) => {
            const contribution = data?.signals?.[key] ?? 0;
            const pct  = maxW > 0 ? Math.min(100, Math.round((contribution / maxW) * 100)) : 0;
            const pts  = Math.round(contribution * 100);
            const maxP = Math.round(maxW * 100);
            return (
              <div key={key} className="signal-bar-item">
                <div className="signal-bar-meta">
                  <span className="signal-bar-name">{SIGNAL_LABELS[key]}</span>
                  <span className="signal-bar-pts">{pts} / {maxP} pts</span>
                </div>
                <div className="signal-bar-track">
                  <div
                    className="signal-bar-fill"
                    style={{ width: pct + '%', background: pct > 0 ? barColor : 'transparent' }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function AssessmentCard({ conclusion, tier, riskData, score, snowSlot }) {
  const { body, action } = parseConclusion(conclusion);
  const t = tier || 'low';
  const headerColor = t === 'high' ? 'var(--risk-high)' : t === 'med' ? 'var(--risk-med)' : 'var(--risk-low)';
  const headerBg    = t === 'high' ? 'var(--risk-high-bg)' : t === 'med' ? 'var(--risk-med-bg)' : 'var(--risk-low-bg)';

  const showStatLine = riskData?.percentile !== undefined;
  const paragraphs   = splitIntoParagraphs(body);

  return (
    <div className="inv-card" style={{ borderLeftColor: headerColor }}>
      <div className="inv-card-header" style={{ background: headerBg }}>
        <span className="inv-card-icon">📋</span>
        <span className="inv-card-label" style={{ color: headerColor }}>Assessment</span>
      </div>
      <div className="inv-card-body">

        {/* MADlib stat line */}
        {showStatLine && (
          <div className={`assessment-stat-line stat-${t}`}>
            <span>MADlib Score: <strong>{riskData.score.toFixed(3)}</strong></span>
            <span className="stat-pipe">|</span>
            <span><strong>{riskData.percentile.toFixed(1)}th</strong> Percentile</span>
            {t === 'high' && (
              <>
                <span className="stat-pipe">|</span>
                <span className="stat-escalation">⬆ CISO Escalation</span>
              </>
            )}
          </div>
        )}

        {/* Narrative — split into paragraphs with bold markdown */}
        {paragraphs.map((para, i) => (
          <p key={i} className="assessment-para">{renderBoldMarkdown(para)}</p>
        ))}

        {/* Recommendation callout */}
        {action && (
          <div className={`assessment-action-box action-${t}`}>
            <span className="assessment-action-label">Recommended Action</span>
            <strong>{renderBoldMarkdown(action)}</strong>
          </div>
        )}

        {/* ServiceNow escalation — rendered inside the Assessment card */}
        {snowSlot}
      </div>
    </div>
  );
}

function AssessmentPlaceholder() {
  const [model, setModel] = React.useState('');

  React.useEffect(() => {
    fetch('/api/health/sovereignty')
      .then(r => r.json())
      .then(d => { if (d.llmModel) setModel(d.llmModel); })
      .catch(() => {});
  }, []);

  return (
    <div className="inv-card assessment-placeholder">
      <div className="inv-card-header" style={{ background: '#f9fafb' }}>
        <span className="inv-card-icon">📋</span>
        <span className="inv-card-label" style={{ color: '#6b7280' }}>Assessment</span>
      </div>
      <div className="inv-card-body">
        <div className="assessment-analyzing">
          <span className="assessment-analyzing-dot" />
          <span className="assessment-analyzing-dot" />
          <span className="assessment-analyzing-dot" />
          <span className="assessment-analyzing-text">{model ? `${model} is reasoning…` : 'AI is reasoning…'}</span>
        </div>
      </div>
    </div>
  );
}

function LoadingCard() {
  return (
    <div className="inv-loading-card">
      <div className="spinner" />
      <span>Analyzing…</span>
    </div>
  );
}

function ErrorCard({ message }) {
  return (
    <div className="inv-error-card">
      <span>✕</span>
      <span>{message}</span>
    </div>
  );
}

// ── Main component ─────────────────────────────────────────────────────────────

function AgentReasoningFeed({ userId, initialTier, onUserSelect }) {
  const [parsedSteps, setParsedSteps] = React.useState({});
  const [active,      setActive]      = React.useState(false);
  const [conclusion,  setConclusion]  = React.useState(null);
  const [finalScore,  setFinalScore]  = React.useState(null);
  const [streamErr,   setStreamErr]   = React.useState(null);
  const [similarResults, setSimilarResults] = React.useState(null);
  const [similarLoading, setSimilarLoading] = React.useState(false);
  const [similarSource,  setSimilarSource]  = React.useState('');
  const [snowIncident,  setSnowIncident]  = React.useState(null);
  const [snowLoading,   setSnowLoading]   = React.useState(false);
  const [snowError,     setSnowError]     = React.useState(null);
  const scrollRef = React.useRef(null);

  // Scroll to top whenever a new investigation starts
  React.useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [userId]);

  // SSE connection — reset and reconnect whenever userId changes
  React.useEffect(() => {
    if (!userId) return;
    setParsedSteps({});
    setConclusion(null);
    setFinalScore(null);
    setStreamErr(null);
    setSimilarResults(null);
    setSimilarLoading(false);
    setSimilarSource('');
    setSnowIncident(null);
    setSnowLoading(false);
    setSnowError(null);
    setActive(true);

    const url = '/api/agent/reasoning-stream?userId=' + encodeURIComponent(userId);
    const es  = new EventSource(url);
    let completed = false;

    es.addEventListener('reasoning-step', e => {
      const parsed = parseStep(e.data);
      if (parsed) {
        setParsedSteps(prev => ({ ...prev, [parsed.category]: parsed.data }));
      }
    });

    es.addEventListener('investigation-complete', e => {
      if (completed) return;
      completed = true;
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
      if (completed) return;
      completed = true;
      let msg = 'Stream error';
      try { msg = JSON.parse(e.data).message || msg; } catch (_) {}
      setStreamErr(msg);
      setActive(false);
      es.close();
    });

    // Prevent EventSource auto-reconnect from starting a duplicate investigation
    es.onerror = () => {
      if (completed || es.readyState === EventSource.CLOSED) {
        setActive(false);
        es.close();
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

  const profile      = parsedSteps.PROFILE || {};
  const riskData     = parsedSteps.RISK_SCORE;
  const computedScore = finalScore !== null ? finalScore : (riskData?.score ?? null);
  // Tier priority:
  //   1. RISK_SCORE SSE step — most authoritative (backend-computed)
  //   2. initialTier — tier passed from heatmap row at click time
  //   3. riskTier(computedScore) — last resort when both above are missing,
  //      but ONLY when score > 0 so riskTier(0) can never silently produce 'low'
  const tier = normalizeTier(riskData?.tier)
             || normalizeTier(initialTier)
             || (computedScore !== null && computedScore > 0 ? riskTier(computedScore) : null);

  const statusClass = active    ? 'status-active'   :
                      streamErr ? 'status-error'     : 'status-complete';
  const statusLabel = active    ? 'Investigating…'  :
                      streamErr ? 'Error'            : 'Complete';

  // Subject stats derived from PROFILE step
  const stats = profile.department ? [
    { label: 'Dept',     value: profile.department },
    { label: 'Position', value: profile.position },
    { label: 'Seniority',value: profile.seniority_years ? parseFloat(profile.seniority_years).toFixed(0) + ' yrs' : '—' },
    { label: 'Status',   value: profile.contractor === 'true' ? 'Contractor' : 'Staff' },
  ] : [];

  return (
    <div className="investigation-panel">
      {/* ── Panel header ── */}
      <div className="inv-header">
        <div className="inv-header-title-row">
          <span className="inv-title">Investigation Report</span>
          <div className={`inv-status ${statusClass}`}>
            <span className="inv-status-dot" />
            {statusLabel}
          </div>
        </div>

        <div className="inv-subject-row">
          <span className="inv-subject-label">Subject:</span>
          <span className="inv-subject-id">{userId}</span>
          {tier && (
            <span className={`risk-badge badge-${tier}`}>
              <span className="badge-dot" />{tierLabel(tier)} Risk
            </span>
          )}
        </div>

        {stats.length > 0 && (
          <div className="inv-subject-stats">
            {stats.map((s, i) => (
              <React.Fragment key={s.label}>
                {i > 0 && <span className="inv-stat-sep">·</span>}
                <div className="inv-stat-item">
                  <span className="inv-stat-label">{s.label}</span>
                  <span className="inv-stat-value">{s.value || '—'}</span>
                </div>
              </React.Fragment>
            ))}
          </div>
        )}
      </div>

      {/* ── Cards scroll ── */}
      <div className="inv-cards-scroll" ref={scrollRef}>

        {/* Assessment — top of panel; placeholder while LLM runs, narrative when complete */}
        {conclusion
          ? <AssessmentCard
              conclusion={conclusion}
              tier={tier}
              riskData={parsedSteps.RISK_SCORE}
              score={computedScore}
              snowSlot={!active && (
                <ServiceNowEscalation
                  conclusion={conclusion}
                  userId={userId}
                  riskData={parsedSteps.RISK_SCORE}
                  finalScore={finalScore}
                  incident={snowIncident}
                  loading={snowLoading}
                  error={snowError}
                  onCreateIncident={() => {
                    setSnowLoading(true);
                    setSnowError(null);
                    const s = finalScore !== null ? finalScore : (parsedSteps.RISK_SCORE?.score ?? 0);
                    const pct = parsedSteps.RISK_SCORE?.percentile ?? 0;
                    const tierStr = s > 0.6 ? 'HIGH' : s > 0.3 ? 'MEDIUM' : 'LOW';
                    const params = new URLSearchParams({
                      employeeId: userId,
                      anomalyTier: tierStr,
                      anomalyScore: s,
                      anomalyPercentile: pct,
                      llmSummary: conclusion.substring(0, 200),
                    });
                    fetch('/api/servicenow/create?' + params.toString(), {
                      headers: { 'Accept': 'application/json' },
                    })
                      .then(r => {
                        if (!r.ok) return r.json().then(d => { throw new Error(d.error || 'HTTP ' + r.status); });
                        return r.json();
                      })
                      .then(data => { setSnowIncident(data); setSnowLoading(false); })
                      .catch(err => { setSnowError(err.message); setSnowLoading(false); });
                  }}
                />
              )}
            />
          : active && <AssessmentPlaceholder />
        }

        {/* Signal cards — stream in sequentially as supporting evidence */}
        {parsedSteps.PROFILE         && <CategoryCard category="PROFILE"         data={parsedSteps.PROFILE}         />}
        {parsedSteps.PHYSICAL_ACCESS && <CategoryCard category="PHYSICAL_ACCESS" data={parsedSteps.PHYSICAL_ACCESS} />}
        {parsedSteps.NETWORK         && <CategoryCard category="NETWORK"         data={parsedSteps.NETWORK}         />}
        {parsedSteps.EXFILTRATION    && <CategoryCard category="EXFILTRATION"    data={parsedSteps.EXFILTRATION}    />}
        {parsedSteps.COMMUNICATIONS  && <CategoryCard category="COMMUNICATIONS"  data={parsedSteps.COMMUNICATIONS}  />}
        {parsedSteps.BEHAVIORAL      && <CategoryCard category="BEHAVIORAL"      data={parsedSteps.BEHAVIORAL}      />}
        {parsedSteps.RISK_SCORE      && (
          <RiskScoreCard data={parsedSteps.RISK_SCORE} tier={tier} score={computedScore} />
        )}
        {streamErr && <ErrorCard message={streamErr} />}

        {/* Similarity search — visible after investigation completes */}
        {conclusion && !active && (
          <SimilaritySection
            userId={userId}
            results={similarResults}
            loading={similarLoading}
            source={similarSource}
            onSearch={() => {
              setSimilarLoading(true);
              fetch('/api/similarity/' + encodeURIComponent(userId))
                .then(r => r.json())
                .then(data => {
                  setSimilarResults(data.results || []);
                  setSimilarSource(data.dataSource || '');
                  setSimilarLoading(false);
                })
                .catch(() => {
                  setSimilarResults([]);
                  setSimilarSource('ERROR');
                  setSimilarLoading(false);
                });
            }}
            onInvestigate={onUserSelect}
          />
        )}

        <div style={{ height: 8 }} />
      </div>
    </div>
  );
}

// ── ServiceNow escalation ──────────────────────────────────────────────────────

const ESCALATION_PATTERNS = [
  /ESCALATE_TO_CISO/i,
  /escalate to the CISO/i,
  /escalate to CISO/i,
  /CISO immediately/i,
  /immediate escalation/i,
];

function isEscalationWarranted(conclusion) {
  if (!conclusion) return false;
  return ESCALATION_PATTERNS.some(p => p.test(conclusion));
}

function ServiceNowEscalation({ conclusion, userId, riskData, finalScore, incident, loading, error, onCreateIncident }) {
  if (!isEscalationWarranted(conclusion)) return null;

  // Already created
  if (incident) {
    return (
      <div className="snow-incident-card">
        <div className="snow-incident-header">✓ ServiceNow Incident Created</div>
        <div className="snow-incident-number">{incident.incidentNumber}</div>
        <div className="snow-incident-details">
          <span>Priority 1 — Critical</span>
          <span className="sim-stat-sep">·</span>
          <span>Assigned: {incident.assignmentGroup}</span>
        </div>
        <div className="snow-incident-details">
          <span>SLA: {incident.sla}</span>
          <span className="sim-stat-sep">·</span>
          <span>State: {incident.state}</span>
        </div>
        <div className="snow-incident-meta">
          ServiceNow integration active · Demo environment
        </div>
      </div>
    );
  }

  // Error with retry
  if (error) {
    return (
      <div style={{ marginTop: 12 }}>
        <div className="snow-error">⚠ Failed to create incident — {error}</div>
        <button className="snow-escalate-btn" onClick={onCreateIncident}>
          Retry
        </button>
      </div>
    );
  }

  // Button
  return (
    <button
      className="snow-escalate-btn"
      onClick={onCreateIncident}
      disabled={loading}
    >
      {loading ? '⏳ Creating ServiceNow incident...' : '🎫 Create ServiceNow Incident'}
    </button>
  );
}

// ── Similarity search section ──────────────────────────────────────────────────

const SOURCE_LABELS = {
  CSV_SAMPLE:    'CSV Sample (500 records)',
  GOLD_JAVA:     'Greenplum Gold Layer (500 employees)',
  GOLD_PGVECTOR: 'Greenplum pgvector',
};

function simTierClass(tier) {
  if (!tier) return 'low';
  const u = tier.toUpperCase();
  return u === 'HIGH' ? 'high' : u === 'MEDIUM' ? 'med' : 'low';
}

function SimilaritySection({ userId, results, loading, source, onSearch, onInvestigate }) {
  // Not yet searched
  if (!results && !loading) {
    return (
      <div className="sim-section">
        <button className="btn-similarity" onClick={onSearch}>
          🔍 Find Similar Behavioral Profiles
        </button>
      </div>
    );
  }

  // Loading
  if (loading) {
    return (
      <div className="sim-section">
        <button className="btn-similarity btn-similarity-loading" disabled>
          <span className="sim-spinner" /> Finding similar profiles…
        </button>
      </div>
    );
  }

  // Results
  const sourceLabel = SOURCE_LABELS[source] || source;

  return (
    <div className="sim-section">
      <div className="sim-card">
        <div className="sim-card-header">
          <span className="sim-card-icon">🔍</span>
          <div>
            <span className="sim-card-title">Similar Behavioral Profiles</span>
            <div className="sim-card-subtitle">
              Top {results.length} matching {userId} pattern · Source: {sourceLabel}
            </div>
          </div>
        </div>

        {results.length === 0 ? (
          <div className="sim-card-body sim-empty">No similar profiles found.</div>
        ) : (
          <div className="sim-card-body">
            {results.map(r => {
              const tc = simTierClass(r.anomalyTier);
              const borderColor = tc === 'high' ? 'var(--risk-high)'
                                : tc === 'med'  ? 'var(--risk-med)'
                                : 'var(--risk-low)';
              return (
                <div key={r.employeeId} className="sim-result" style={{ borderLeftColor: borderColor }}>
                  <div className="sim-result-top">
                    <span className="sim-result-id">{r.employeeId}</span>
                    <span className={`risk-badge badge-${tc}`}>
                      <span className="badge-dot" />{r.anomalyTier}
                    </span>
                  </div>
                  <div className="sim-result-stats">
                    <span>Score: <strong>{Math.round(r.anomalyScore * 100)}</strong></span>
                    <span className="sim-stat-sep">|</span>
                    <span>Similarity: <strong className="sim-pct">{Math.round(r.similarityScore * 100)}%</strong></span>
                    <span className="sim-stat-sep">|</span>
                    <span>Cross-domain: {r.crossDomainAnomalyCount}</span>
                  </div>
                  {r.department && (
                    <div className="sim-result-dept">{r.department}</div>
                  )}
                  <button
                    className="btn-investigate-sim"
                    onClick={e => { e.stopPropagation(); onInvestigate && onInvestigate(r.employeeId, r.anomalyTier); }}
                  >
                    Investigate →
                  </button>
                </div>
              );
            })}
          </div>
        )}

        <div className="sim-footer">
          Powered by nomic-embed-text · Tanzu GenAI Embeddings · Air-Gapped
        </div>
      </div>
    </div>
  );
}

window.AgentReasoningFeed = AgentReasoningFeed;
