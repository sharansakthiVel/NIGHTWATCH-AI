import React from 'react';
import {
  ActivityBarChart,
  DonutChart,
  HorizontalBarList,
} from '../components/Charts';
import { ScoreBar } from '../components/Badges';

export function AnalyticsView({ dashboard, config }) {
  if (!dashboard) {
    return (
      <div className="card">
        <div className="empty-state">Loading analytics...</div>
      </div>
    );
  }

  const {
    hourly_activity,
    daily_activity,
    severity_distribution,
    top_cities,
    riskiest_users,
    department_breakdown,
  } = dashboard;

  const sevColors = {
    CRITICAL: '#f43f5e',
    HIGH: '#f97316',
    MEDIUM: '#f59e0b',
    LOW: '#38bdf8',
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <section className="rule-spec-grid">
        <div className="rule-spec-card">
          <span className="rule-tag rule-bf" style={{ alignSelf: 'flex-start' }}>
            Rule A · Brute Force
          </span>
          <strong>
            {config?.brute_force_threshold ?? 5}+ failed attempts / {config?.brute_force_window_minutes ?? 10} min
          </strong>
          <p>Rolling per-user window with burst deduplication and full attempt evidence.</p>
        </div>

        <div className="rule-spec-card">
          <span className="rule-tag rule-geo" style={{ alignSelf: 'flex-start' }}>
            Rule B · Geo Anomaly
          </span>
          <strong>
            &ge; {(config?.geo_distance_threshold_km ?? 3000).toLocaleString()} km / {config?.geo_time_window_minutes ?? 60} min
          </strong>
          <p>
            Haversine great-circle distance across {config?.known_cities_count ?? 50}+ known cities;
            unknown cities safely ignored.
          </p>
        </div>

        <div className="rule-spec-card">
          <span className="rule-tag rule-uh" style={{ alignSelf: 'flex-start' }}>
            Rule C · Unusual Hours
          </span>
          <strong>
            Successful logins {String(config?.unusual_hour_start ?? 1).padStart(2, '0')}:00–
            {String(config?.unusual_hour_end ?? 4).padStart(2, '0')}:00
          </strong>
          <p>Flags overnight successful sign-ins only; failed logins are intentionally excluded.</p>
        </div>
      </section>

      <section className="grid-2-1">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Hourly Login Pattern (24h)</h2>
              <div className="card-sub">
                Shaded region marks the monitored unusual-hours window (01:00–04:00)
              </div>
            </div>
          </div>
          <ActivityBarChart data={hourly_activity} height={240} highlightRange={[1, 4]} />
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Severity Breakdown</h2>
              <div className="card-sub">Transparent risk-score tiers (0–100)</div>
            </div>
          </div>
          <DonutChart
            centerLabel="Total"
            segments={severity_distribution.map((s) => ({
              label: s.severity,
              count: s.count,
              color: sevColors[s.severity] || '#38bdf8',
            }))}
          />
        </div>
      </section>

      <section className="grid-2">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Daily Authentication Volume</h2>
              <div className="card-sub">Successful vs failed login counts across dates</div>
            </div>
          </div>
          <ActivityBarChart data={daily_activity} height={210} />
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Top Login Origin Cities</h2>
              <div className="card-sub">Includes unknown cities safely tracked outside geo-matching</div>
            </div>
          </div>
          <HorizontalBarList
            items={top_cities.map((c) => ({
              label: c.city,
              value: c.count,
              displayValue: `${c.count} events`,
              color: c.city === 'AtlantisCity' || c.city === 'Unknown' ? '#f59e0b' : '#38bdf8',
            }))}
          />
        </div>
      </section>

      <section className="grid-2">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Accounts by Risk Exposure</h2>
              <div className="card-sub">Ranked by peak alert risk score and alert count</div>
            </div>
          </div>
          <div className="table-scroll">
            <table className="data-table compact">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Dept</th>
                  <th>Logins</th>
                  <th>Failed</th>
                  <th>Alerts</th>
                  <th>Peak Score</th>
                </tr>
              </thead>
              <tbody>
                {riskiest_users.map((u) => (
                  <tr key={u.user}>
                    <td className="cell-strong">{u.user}</td>
                    <td className="muted">{u.department}</td>
                    <td className="mono">{u.total_logins}</td>
                    <td className="mono text-rose">{u.failed_logins}</td>
                    <td className="mono text-amber">{u.alert_count}</td>
                    <td>
                      <ScoreBar score={u.max_risk_score} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Department Failure Rates</h2>
              <div className="card-sub">Authentication friction across business units</div>
            </div>
          </div>
          <HorizontalBarList
            items={department_breakdown.map((d) => ({
              label: d.department,
              value: d.failure_rate,
              displayValue: `${d.failure_rate}% (${d.failed}/${d.total})`,
              color: d.failure_rate >= 25 ? '#f43f5e' : d.failure_rate >= 10 ? '#f59e0b' : '#10b981',
            }))}
          />
        </div>
      </section>
    </div>
  );
}
