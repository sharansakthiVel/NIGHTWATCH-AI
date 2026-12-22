import React, { useState } from 'react';
import { CheckCircleIcon, InfoIcon, ShieldAlertIcon } from '../components/Icons';
import {
  formatTimestamp,
  IncidentStatusBadge,
  LoginStatusBadge,
  RuleTag,
  ScoreBar,
  SeverityBadge,
} from '../components/Badges';

export function IncidentsView({
  incidents = [],
  alerts = [],
  selectedIncidentId,
  onSelectIncidentId,
  onUpdateIncident,
  onSelectAlert,
  filterUser,
  onClearFilterUser,
}) {
  const [drafts, setDrafts] = useState({});
  const [saving, setSaving] = useState(false);

  const visibleIncidents = filterUser
    ? incidents.filter((i) => i.user.toLowerCase() === filterUser.toLowerCase())
    : incidents;

  const active =
    visibleIncidents.find((i) => i.incident_id === selectedIncidentId) ||
    visibleIncidents[0] ||
    null;

  const activeDraft = active ? drafts[active.incident_id] : null;
  const statusDraft = activeDraft?.status ?? active?.status ?? 'open';
  const noteDraft = activeDraft?.note ?? active?.analyst_note ?? '';

  const setStatusDraft = (value) => {
    if (!active) return;
    setDrafts((prev) => ({
      ...prev,
      [active.incident_id]: { status: value, note: noteDraft },
    }));
  };

  const setNoteDraft = (value) => {
    if (!active) return;
    setDrafts((prev) => ({
      ...prev,
      [active.incident_id]: { status: statusDraft, note: value },
    }));
  };

  const handleSave = async () => {
    if (!active) return;
    setSaving(true);
    try {
      await onUpdateIncident(active.incident_id, statusDraft, noteDraft);
    } finally {
      setSaving(false);
    }
  };

  const openLinkedAlert = (alertId) => {
    const found = alerts.find((a) => a.alert_id === alertId);
    if (found) onSelectAlert(found);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="notice-box">
        <InfoIcon size={16} />
        <span>
          <strong>Intelligent Incident Correlation:</strong> Related alerts belonging to the same
          account within the correlation window are grouped into unified timelines. Multiple alerts
          elevate investigation priority, but never automatically confirm account compromise.
        </span>
      </div>

      {filterUser && (
        <div className="toolbar">
          <span className="status-chip">
            Filtered by user: <strong style={{ color: 'var(--text-primary)' }}>{filterUser}</strong>
          </span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClearFilterUser}>
            Clear Filter
          </button>
        </div>
      )}

      <div className="incident-layout">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Correlated Incidents ({visibleIncidents.length})</h2>
          </div>
          <div className="incident-list">
            {visibleIncidents.length === 0 ? (
              <div className="empty-state">No incidents found.</div>
            ) : (
              visibleIncidents.map((inc) => (
                <div
                  key={inc.incident_id}
                  className={`incident-select-card ${
                    active?.incident_id === inc.incident_id ? 'active' : ''
                  }`}
                  onClick={() => onSelectIncidentId(inc.incident_id)}
                >
                  <div className="incident-mini-top">
                    <span className="mono text-sky" style={{ fontSize: 11.5, fontWeight: 600 }}>
                      {inc.incident_id}
                    </span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <div style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: 13.5 }}>
                    {inc.title}
                  </div>
                  <div className="incident-mini-meta">
                    <span>
                      User: <strong style={{ color: 'var(--text-primary)' }}>{inc.user}</strong>
                    </span>
                    <span>{inc.alert_count} alert(s)</span>
                    <IncidentStatusBadge status={inc.status} />
                  </div>
                  <div style={{ marginTop: 2 }}>
                    <ScoreBar score={inc.risk_score} />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="card">
          {!active ? (
            <div className="empty-state">
              <ShieldAlertIcon size={24} />
              <span>Select an incident to investigate its correlated timeline and evidence.</span>
            </div>
          ) : (
            <>
              <div className="card-header">
                <div>
                  <div className="mono text-sky" style={{ fontSize: 12, fontWeight: 600 }}>
                    {active.incident_id} · Account: {active.user}
                  </div>
                  <h2 className="card-title" style={{ fontSize: 18, marginTop: 3 }}>
                    {active.title}
                  </h2>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <SeverityBadge severity={active.severity} />
                  <IncidentStatusBadge status={active.status} />
                </div>
              </div>

              <div className="drawer-meta-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
                <div className="meta-box">
                  <span className="meta-label">Risk Score</span>
                  <ScoreBar score={active.risk_score} />
                </div>
                <div className="meta-box">
                  <span className="meta-label">Linked Alerts</span>
                  <span className="meta-value mono">{active.alert_count}</span>
                </div>
                <div className="meta-box">
                  <span className="meta-label">First Seen</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {formatTimestamp(active.first_seen)}
                  </span>
                </div>
                <div className="meta-box">
                  <span className="meta-label">Last Seen</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {formatTimestamp(active.last_seen)}
                  </span>
                </div>
              </div>

              <section className="drawer-section">
                <h3>Incident Summary</h3>
                <p className="drawer-text">{active.summary}</p>
                <div className="window-strip" style={{ flexDirection: 'column', gap: 4 }}>
                  <strong style={{ color: 'var(--text-secondary)', fontSize: 11.5 }}>
                    Transparent Correlation Logic
                  </strong>
                  <span>{active.correlation_reasoning}</span>
                </div>
              </section>

              <section className="drawer-section">
                <h3>Correlated Alert Timeline</h3>
                <div className="timeline">
                  {(active.timeline || []).map((entry) => {
                    const sevClass = (entry.severity || 'low').toLowerCase();
                    return (
                      <div key={entry.alert_id} className="timeline-item">
                        <span className={`timeline-dot ${sevClass}`} />
                        <div className="timeline-box">
                          <div className="timeline-head">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <RuleTag ruleCode={entry.rule_code} type={entry.type} />
                              <SeverityBadge severity={entry.severity} />
                              <span className="mono muted" style={{ fontSize: 11.5 }}>
                                Score {entry.risk_score}
                              </span>
                            </div>
                            <span className="mono muted" style={{ fontSize: 11.5 }}>
                              {formatTimestamp(entry.timestamp)}
                            </span>
                          </div>
                          <div style={{ color: 'var(--text-primary)', fontSize: 13 }}>
                            {entry.summary}
                          </div>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 2 }}>
                            <span className="muted" style={{ fontSize: 12 }}>
                              {entry.evidence_count} supporting login record(s)
                            </span>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => openLinkedAlert(entry.alert_id)}
                            >
                              Inspect Evidence
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>

              <section className="drawer-section">
                <h3>Preserved Supporting Evidence ({active.evidence?.length || 0} unique records)</h3>
                <div className="table-scroll">
                  <table className="data-table compact">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Status</th>
                        <th>City</th>
                        <th>IP Address</th>
                        <th>Device</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(active.evidence || []).map((ev, idx) => (
                        <tr key={`${ev.timestamp}-${idx}`}>
                          <td className="mono nowrap">{formatTimestamp(ev.timestamp)}</td>
                          <td>
                            <LoginStatusBadge status={ev.status} />
                          </td>
                          <td>{ev.city}</td>
                          <td className="mono">{ev.ip_address}</td>
                          <td className="muted">{ev.device}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="drawer-section">
                <h3>Recommended Investigation Steps</h3>
                <ul className="action-list">
                  {(active.recommended_steps || []).map((step, idx) => (
                    <li key={idx}>
                      <CheckCircleIcon size={15} className="text-emerald" />
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              </section>

              <section className="drawer-section">
                <h3>Analyst Triage (Non-Destructive)</h3>
                <div className="grid-2" style={{ alignItems: 'end' }}>
                  <div>
                    <label className="meta-label" style={{ display: 'block', marginBottom: 6 }}>
                      Investigation Status
                    </label>
                    <select
                      className="select"
                      style={{ width: '100%' }}
                      value={statusDraft}
                      onChange={(e) => setStatusDraft(e.target.value)}
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={handleSave}
                    disabled={saving}
                  >
                    {saving ? 'Saving...' : 'Save Triage Update'}
                  </button>
                </div>
                <textarea
                  className="textarea"
                  placeholder="Add investigation notes (e.g., confirmed VPN travel with user, reviewed MFA logs)..."
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                />
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
