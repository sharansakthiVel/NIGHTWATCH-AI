import React from 'react';
import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowRightIcon,
  LayersIcon,
  PlayCircleIcon,
  ShieldAlertIcon,
} from '../components/Icons';
import {
  formatTimestamp,
  IncidentStatusBadge,
  RuleTag,
  ScoreBar,
  SeverityBadge,
} from '../components/Badges';
import { ActivityBarChart, DonutChart } from '../components/Charts';

export function OverviewView({ dashboard, onSelectAlert, onNavigate, onOpenIncident }) {
  if (!dashboard) {
    return (
      <div className="card">
        <div className="empty-state">Loading security telemetry...</div>
      </div>
    );
  }

  const { kpis, threat_distribution, hourly_activity, recent_incidents, latest_alerts } =
    dashboard;

  const donutSegments = [
    {
      label: 'Brute Force Attack',
      count: threat_distribution.find((t) => t.code === 'BRUTE_FORCE')?.count || 0,
      color: '#f43f5e',
    },
    {
      label: 'Geographical Anomaly',
      count: threat_distribution.find((t) => t.code === 'GEO_ANOMALY')?.count || 0,
      color: '#38bdf8',
    },
    {
      label: 'Unusual Hours Login',
      count: threat_distribution.find((t) => t.code === 'UNUSUAL_HOURS')?.count || 0,
      color: '#f59e0b',
    },
  ];

  return (
    <>
      <section className="kpi-grid">
        <div className="kpi-card" style={{ '--kpi-accent': '#38bdf8' }}>
          <div className="kpi-top">
            <span>Login Events Processed</span>
            <ActivityIcon size={16} className="text-sky" />
          </div>
          <div className="kpi-value">{kpis.total_events}</div>
          <div className="kpi-foot">
            {kpis.unique_users} users across {kpis.unique_cities} cities
          </div>
        </div>

        <div className="kpi-card" style={{ '--kpi-accent': '#f59e0b' }}>
          <div className="kpi-top">
            <span>Suspicious Alerts</span>
            <AlertTriangleIcon size={16} className="text-amber" />
          </div>
          <div className="kpi-value">{kpis.total_alerts}</div>
          <div className="kpi-foot">
            {kpis.medium_alerts} medium · {kpis.low_alerts} low
          </div>
        </div>

        <div className="kpi-card" style={{ '--kpi-accent': '#f43f5e' }}>
          <div className="kpi-top">
            <span>Critical &amp; High Alerts</span>
            <ShieldAlertIcon size={16} className="text-rose" />
          </div>
          <div className="kpi-value">{kpis.critical_and_high_alerts}</div>
          <div className="kpi-foot">
            {kpis.critical_alerts} critical · {kpis.high_alerts} high priority
          </div>
        </div>

        <div className="kpi-card" style={{ '--kpi-accent': '#f97316' }}>
          <div className="kpi-top">
            <span>Failed Login Rate</span>
            <LayersIcon size={16} className="text-orange" />
          </div>
          <div className="kpi-value">{kpis.failure_rate}%</div>
          <div className="kpi-foot">
            {kpis.failed_events} failed of {kpis.total_events} attempts
          </div>
        </div>
      </section>

      <section className="grid-2-1">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">24-Hour Login Activity &amp; Alert Density</h2>
              <div className="card-sub">
                Authentication outcomes by hour of day with unusual-hours monitoring band (01:00–04:00)
              </div>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onNavigate('analytics')}
            >
              Deep Analytics
              <ArrowRightIcon size={13} />
            </button>
          </div>
          <ActivityBarChart data={hourly_activity} height={240} highlightRange={[1, 4]} />
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Threat Distribution</h2>
              <div className="card-sub">Alerts grouped by mandatory detection rule</div>
            </div>
          </div>
          <DonutChart segments={donutSegments} centerLabel="Alerts" />
        </div>
      </section>

      <section className="grid-2-1">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Latest Security Alerts</h2>
              <div className="card-sub">Click any alert to inspect evidence and risk scoring</div>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onNavigate('alerts')}
            >
              View All Alerts
              <ArrowRightIcon size={13} />
            </button>
          </div>

          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>User</th>
                  <th>Alert Type</th>
                  <th>Score</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {latest_alerts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="muted" style={{ textAlign: 'center', padding: 24 }}>
                      No alerts detected in the current dataset.
                    </td>
                  </tr>
                ) : (
                  latest_alerts.map((alert) => (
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
                      <td>
                        <ScoreBar score={alert.risk_score} />
                      </td>
                      <td className="mono nowrap muted">{formatTimestamp(alert.time)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Recent Correlated Incidents</h2>
              <div className="card-sub">
                {kpis.multi_vector_incidents} multi-vector incident(s) detected
              </div>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onNavigate('incidents')}
            >
              Investigate
            </button>
          </div>

          <div className="incident-list">
            {recent_incidents.length === 0 ? (
              <div className="empty-state">No correlated incidents yet.</div>
            ) : (
              recent_incidents.map((inc) => (
                <div
                  key={inc.incident_id}
                  className="incident-mini"
                  onClick={() => onOpenIncident(inc.incident_id)}
                >
                  <div className="incident-mini-top">
                    <span className="mono text-sky" style={{ fontSize: 11.5, fontWeight: 600 }}>
                      {inc.incident_id}
                    </span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <div className="incident-mini-title">{inc.title}</div>
                  <div className="incident-mini-meta">
                    <span>User: <strong style={{ color: 'var(--text-primary)' }}>{inc.user}</strong></span>
                    <span>{inc.alert_count} alert(s)</span>
                    <IncidentStatusBadge status={inc.status} />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </section>

      <section className="replay-banner">
        <div>
          <strong style={{ fontSize: 14.5 }}>Live Attack Replay Ready</strong>
          <div className="card-sub" style={{ marginTop: 3 }}>
            Watch synthetic login events stream into the detection engine and trigger live
            brute-force, geo-anomaly, unusual-hour alerts, and correlated incidents.
          </div>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => onNavigate('replay')}
        >
          <PlayCircleIcon size={16} />
          Launch Attack Replay
        </button>
      </section>
    </>
  );
}
