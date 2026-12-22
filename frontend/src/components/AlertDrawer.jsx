import React from 'react';
import {
  CheckCircleIcon,
  CloseIcon,
  InfoIcon,
  ShieldAlertIcon,
} from './Icons';
import {
  formatTimestamp,
  LoginStatusBadge,
  RuleTag,
  ScoreBar,
  SeverityBadge,
} from './Badges';

export function AlertDrawer({ alert, onClose, onJumpToUserIncidents }) {
  if (!alert) return null;

  return (
    <div className="drawer-backdrop" onClick={onClose} role="dialog" aria-modal="true">
      <aside className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <div>
            <div className="drawer-eyebrow mono">{alert.alert_id}</div>
            <h2 className="drawer-title">{alert.type}</h2>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="Close alert inspector"
          >
            <CloseIcon size={18} />
          </button>
        </div>

        <div className="drawer-body">
          <div className="drawer-meta-grid">
            <div className="meta-box">
              <span className="meta-label">Account</span>
              <span className="meta-value">{alert.user}</span>
            </div>
            <div className="meta-box">
              <span className="meta-label">Severity</span>
              <div>
                <SeverityBadge severity={alert.severity} />
              </div>
            </div>
            <div className="meta-box">
              <span className="meta-label">Risk Score</span>
              <ScoreBar score={alert.risk_score} />
            </div>
            <div className="meta-box">
              <span className="meta-label">Rule Engine</span>
              <div>
                <RuleTag ruleCode={alert.rule_code} type={alert.rule_code} />
              </div>
            </div>
          </div>

          <div className="notice-box">
            <InfoIcon size={16} />
            <span>
              <strong>Explainable Threat Intelligence:</strong> Alerts highlight suspicious
              authentication patterns for investigation and do not confirm malicious compromise.
              {alert.is_simulated ? ' (Synthetic simulation data)' : ''}
            </span>
          </div>

          <section className="drawer-section">
            <h3>What happened?</h3>
            <p className="drawer-text">{alert.what_happened || alert.reason}</p>
            <div className="window-strip mono">
              <span>Window Start: {formatTimestamp(alert.window_start || alert.time)}</span>
              <span>Window End: {formatTimestamp(alert.window_end || alert.time)}</span>
            </div>
          </section>

          <section className="drawer-section">
            <h3>Why was it flagged?</h3>
            <p className="drawer-text">{alert.why_flagged || alert.reason}</p>
          </section>

          {alert.score_breakdown?.length > 0 && (
            <section className="drawer-section">
              <h3>Transparent Risk Scoring ({alert.risk_score}/100)</h3>
              <div className="breakdown-list">
                {alert.score_breakdown.map((factor, idx) => (
                  <div key={`${factor.factor}-${idx}`} className="breakdown-item">
                    <div>
                      <div className="breakdown-factor">{factor.factor}</div>
                      <div className="breakdown-detail">{factor.detail}</div>
                    </div>
                    <span className="breakdown-points mono">+{factor.points}</span>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="drawer-section">
            <h3>Supporting Evidence ({alert.evidence?.length || 0} records)</h3>
            <div className="table-scroll">
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Status</th>
                    <th>City</th>
                    <th>IP Address</th>
                    <th>Method</th>
                  </tr>
                </thead>
                <tbody>
                  {(alert.evidence || []).map((ev, idx) => (
                    <tr key={`${ev.timestamp}-${idx}`}>
                      <td className="mono nowrap">{formatTimestamp(ev.timestamp)}</td>
                      <td>
                        <LoginStatusBadge status={ev.status} />
                      </td>
                      <td>{ev.city}</td>
                      <td className="mono">{ev.ip_address}</td>
                      <td className="muted">{ev.auth_method || 'Password'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="drawer-section">
            <h3>Recommended Investigation Steps</h3>
            <ul className="action-list">
              {(alert.recommended_actions || []).map((step, idx) => (
                <li key={idx}>
                  <CheckCircleIcon size={15} className="text-sky" />
                  <span>{step}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>

        <div className="drawer-footer">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onClose}
          >
            Close
          </button>
          {onJumpToUserIncidents && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onJumpToUserIncidents(alert.user)}
            >
              <ShieldAlertIcon size={15} />
              View {alert.user}&apos;s Incidents
            </button>
          )}
        </div>
      </aside>
    </div>
  );
}
