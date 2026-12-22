import React, { useMemo, useState } from 'react';
import { RefreshIcon, SearchIcon } from '../components/Icons';
import {
  formatTimestamp,
  RuleTag,
  ScoreBar,
  SeverityBadge,
} from '../components/Badges';

export function AlertsView({ alerts = [], onSelectAlert, onRunDetection, busy }) {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('ALL');
  const [ruleCode, setRuleCode] = useState('ALL');
  const [sortBy, setSortBy] = useState('risk_score');
  const [sortOrder, setSortOrder] = useState('desc');

  const toggleSort = (col) => {
    if (sortBy === col) {
      setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(col);
      setSortOrder(col === 'user' || col === 'type' ? 'asc' : 'desc');
    }
  };

  const sortIndicator = (col) => {
    if (sortBy !== col) return ' ↕';
    return sortOrder === 'desc' ? ' ↓' : ' ↑';
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = alerts.filter((a) => {
      if (severity !== 'ALL' && a.severity !== severity) return false;
      if (ruleCode !== 'ALL' && a.rule_code !== ruleCode) return false;
      if (!q) return true;
      return (
        a.user.toLowerCase().includes(q) ||
        a.type.toLowerCase().includes(q) ||
        a.reason.toLowerCase().includes(q) ||
        a.alert_id.toLowerCase().includes(q)
      );
    });

    const mult = sortOrder === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      if (sortBy === 'risk_score') return (a.risk_score - b.risk_score) * mult;
      const va = String(a[sortBy] || '').toLowerCase();
      const vb = String(b[sortBy] || '').toLowerCase();
      return va.localeCompare(vb) * mult;
    });
  }, [alerts, search, severity, ruleCode, sortBy, sortOrder]);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Security Alerts ({filtered.length} of {alerts.length})</h2>
          <div className="card-sub">
            Filter, sort, and click any row to open full explainable threat intelligence
          </div>
        </div>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={onRunDetection}
          disabled={busy}
        >
          <RefreshIcon size={14} />
          {busy ? 'Analyzing...' : 'Re-run Detection'}
        </button>
      </div>

      <div className="toolbar">
        <div className="input-wrap">
          <SearchIcon size={15} />
          <input
            type="text"
            className="input"
            placeholder="Search user, alert ID, rule, or explanation..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <select
          className="select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter by severity"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <select
          className="select"
          value={ruleCode}
          onChange={(e) => setRuleCode(e.target.value)}
          aria-label="Filter by detection rule"
        >
          <option value="ALL">All Detection Rules</option>
          <option value="BRUTE_FORCE">Brute Force Attack</option>
          <option value="GEO_ANOMALY">Geographical Anomaly</option>
          <option value="UNUSUAL_HOURS">Unusual Hours Login</option>
        </select>
      </div>

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th className="sortable" onClick={() => toggleSort('risk_score')}>
                Severity{sortIndicator('risk_score')}
              </th>
              <th className="sortable" onClick={() => toggleSort('user')}>
                Username{sortIndicator('user')}
              </th>
              <th className="sortable" onClick={() => toggleSort('type')}>
                Alert Type{sortIndicator('type')}
              </th>
              <th className="sortable" onClick={() => toggleSort('time')}>
                Timestamp{sortIndicator('time')}
              </th>
              <th>Risk Score</th>
              <th>Explanation</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7}>
                  <div className="empty-state">
                    No alerts match the current filters.
                  </div>
                </td>
              </tr>
            ) : (
              filtered.map((alert) => (
                <tr
                  key={alert.alert_id}
                  className="clickable"
                  onClick={() => onSelectAlert(alert)}
                >
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td className="cell-strong">{alert.user}</td>
                  <td>
                    <RuleTag ruleCode={alert.rule_code} type={alert.type} />
                  </td>
                  <td className="mono nowrap muted">{formatTimestamp(alert.time)}</td>
                  <td>
                    <ScoreBar score={alert.risk_score} />
                  </td>
                  <td className="cell-reason" title={alert.reason}>
                    {alert.reason}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectAlert(alert);
                      }}
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
