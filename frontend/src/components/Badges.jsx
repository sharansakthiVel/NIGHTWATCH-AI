import React from 'react';
import { ClockIcon, GlobeIcon, LockIcon } from './Icons';

export function formatTimestamp(iso) {
  if (!iso) return '—';
  return iso.replace('T', ' ').slice(0, 19);
}

export function SeverityBadge({ severity }) {
  const level = (severity || 'LOW').toUpperCase();
  const cls =
    level === 'CRITICAL'
      ? 'badge badge-critical'
      : level === 'HIGH'
      ? 'badge badge-high'
      : level === 'MEDIUM'
      ? 'badge badge-medium'
      : 'badge badge-low';
  return <span className={cls}>{level}</span>;
}

export function LoginStatusBadge({ status }) {
  const ok = (status || '').toLowerCase() === 'success';
  return (
    <span className={ok ? 'badge badge-success' : 'badge badge-failed'}>
      <span className="badge-dot" />
      {ok ? 'Success' : 'Failed'}
    </span>
  );
}

export function IncidentStatusBadge({ status }) {
  const val = (status || 'open').toLowerCase();
  const labels = {
    open: 'Open',
    investigating: 'Investigating',
    resolved: 'Resolved',
    false_positive: 'False Positive',
  };
  return <span className={`badge badge-status-${val}`}>{labels[val] || val}</span>;
}

export function RuleTag({ ruleCode, type }) {
  const code = (ruleCode || '').toUpperCase();
  let Icon = LockIcon;
  let colorClass = 'rule-bf';
  if (code === 'GEO_ANOMALY' || /geo/i.test(type || '')) {
    Icon = GlobeIcon;
    colorClass = 'rule-geo';
  } else if (code === 'UNUSUAL_HOURS' || /unusual/i.test(type || '')) {
    Icon = ClockIcon;
    colorClass = 'rule-uh';
  }
  return (
    <span className={`rule-tag ${colorClass}`}>
      <Icon size={13} />
      <span>{type || code}</span>
    </span>
  );
}

export function ScoreBar({ score = 0 }) {
  const val = Math.max(0, Math.min(100, Number(score) || 0));
  const color =
    val >= 85
      ? 'var(--sev-critical)'
      : val >= 65
      ? 'var(--sev-high)'
      : val >= 40
      ? 'var(--sev-medium)'
      : 'var(--sev-low)';

  return (
    <div className="score-bar-wrap">
      <div className="score-bar-track">
        <div className="score-bar-fill" style={{ width: `${val}%`, backgroundColor: color }} />
      </div>
      <span className="score-bar-num" style={{ color }}>
        {val}
      </span>
    </div>
  );
}
