import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api';
import {
  InfoIcon,
  PauseIcon,
  PlayIcon,
  RotateCcwIcon,
  SkipForwardIcon,
} from '../components/Icons';
import {
  formatTimestamp,
  LoginStatusBadge,
  RuleTag,
  ScoreBar,
  SeverityBadge,
} from '../components/Badges';

export function ReplayView({ onSelectAlert, onToast }) {
  const [state, setState] = useState(null);
  const [speedMs, setSpeedMs] = useState(650);
  const [loading, setLoading] = useState(true);
  const [recentTriggers, setRecentTriggers] = useState([]);
  const timerRef = useRef(null);

  const loadState = useCallback(async () => {
    try {
      const data = await api.replayState();
      setState(data);
      if (data.speed_ms) setSpeedMs(data.speed_ms);
    } catch (err) {
      onToast?.(err.message, 'error');
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    loadState();
  }, [loadState]);

  const runStep = useCallback(async (steps = 1) => {
    try {
      const next = await api.replayStep(steps);
      setState(next);
      if (next.newly_triggered_alerts?.length > 0) {
        setRecentTriggers((prev) => [
          ...next.newly_triggered_alerts.map((a) => ({
            ...a,
            triggeredAtEvent: next.current_index,
          })),
          ...prev,
        ].slice(0, 10));
      }
      return next;
    } catch (err) {
      onToast?.(err.message, 'error');
      return null;
    }
  }, [onToast]);

  // Progressive automatic playback while status === 'running'
  useEffect(() => {
    if (state?.status !== 'running') {
      if (timerRef.current) clearInterval(timerRef.current);
      return undefined;
    }
    timerRef.current = setInterval(() => {
      runStep(1);
    }, speedMs);
    return () => clearInterval(timerRef.current);
  }, [state?.status, speedMs, runStep]);

  const handleStart = async () => {
    try {
      if (state?.status === 'completed') setRecentTriggers([]);
      const next = await api.replayStart(speedMs);
      setState(next);
    } catch (err) {
      onToast?.(err.message, 'error');
    }
  };

  const handlePause = async () => {
    try {
      const next = await api.replayPause();
      setState(next);
    } catch (err) {
      onToast?.(err.message, 'error');
    }
  };

  const handleReset = async () => {
    try {
      const next = await api.replayReset();
      setState(next);
      setRecentTriggers([]);
    } catch (err) {
      onToast?.(err.message, 'error');
    }
  };

  if (loading || !state) {
    return (
      <div className="card">
        <div className="empty-state">Initializing simulation console...</div>
      </div>
    );
  }

  const isRunning = state.status === 'running';
  const statusLabel =
    state.status === 'running'
      ? 'SIMULATION ACTIVE'
      : state.status === 'paused'
      ? 'PAUSED'
      : state.status === 'completed'
      ? 'COMPLETED'
      : 'READY';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="notice-box">
        <InfoIcon size={16} />
        <span>
          <strong>Synthetic Live Attack Replay:</strong> Events are replayed sequentially from the
          fictional company dataset. All three detection rules and incident correlation execute
          live as each event arrives — no real user accounts or external systems are involved.
        </span>
      </div>

      <section className="card">
        <div className="card-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className="status-chip">
                <span
                  className={`status-dot ${isRunning ? 'pulse' : ''}`}
                  style={{
                    backgroundColor: isRunning
                      ? '#10b981'
                      : state.status === 'completed'
                      ? '#38bdf8'
                      : '#f59e0b',
                  }}
                />
                <span className="mono" style={{ fontSize: 11.5 }}>{statusLabel}</span>
              </span>
              <span className="mono muted" style={{ fontSize: 12.5 }}>
                {state.current_index} / {state.total_events} events ({state.progress_percent}%)
              </span>
            </div>
          </div>

          <div className="toolbar">
            <select
              className="select"
              value={speedMs}
              onChange={(e) => setSpeedMs(Number(e.target.value))}
              aria-label="Replay speed"
            >
              <option value={1200}>Slow (1.2s/event)</option>
              <option value={650}>Normal (0.65s/event)</option>
              <option value={280}>Fast (0.28s/event)</option>
            </select>

            {!isRunning ? (
              <button type="button" className="btn btn-primary" onClick={handleStart}>
                <PlayIcon size={14} />
                {state.status === 'paused' ? 'Resume' : state.status === 'completed' ? 'Replay Again' : 'Start Replay'}
              </button>
            ) : (
              <button type="button" className="btn btn-secondary" onClick={handlePause}>
                <PauseIcon size={14} />
                Pause
              </button>
            )}

            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => runStep(1)}
              disabled={isRunning || state.current_index >= state.total_events}
            >
              <SkipForwardIcon size={14} />
              Step +1
            </button>

            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => runStep(5)}
              disabled={isRunning || state.current_index >= state.total_events}
            >
              Step +5
            </button>

            <button type="button" className="btn btn-danger" onClick={handleReset}>
              <RotateCcwIcon size={14} />
              Reset
            </button>
          </div>
        </div>

        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${state.progress_percent}%` }} />
        </div>

        <div className="kpi-grid">
          <div className="kpi-card" style={{ '--kpi-accent': '#38bdf8' }}>
            <span className="kpi-top">Processed Events</span>
            <div className="kpi-value">{state.stats.processed_count}</div>
            <div className="kpi-foot">{state.stats.success_count} success · {state.stats.failed_count} failed</div>
          </div>
          <div className="kpi-card" style={{ '--kpi-accent': '#f59e0b' }}>
            <span className="kpi-top">Live Alerts Triggered</span>
            <div className="kpi-value">{state.stats.alert_count}</div>
            <div className="kpi-foot">
              {state.stats.severity_counts.CRITICAL || 0} critical · {state.stats.severity_counts.HIGH || 0} high
            </div>
          </div>
          <div className="kpi-card" style={{ '--kpi-accent': '#f43f5e' }}>
            <span className="kpi-top">Correlated Incidents</span>
            <div className="kpi-value">{state.stats.incident_count}</div>
            <div className="kpi-foot">Updated on every incoming event</div>
          </div>
          <div className="kpi-card" style={{ '--kpi-accent': '#10b981' }}>
            <span className="kpi-top">Remaining in Queue</span>
            <div className="kpi-value">{Math.max(0, state.total_events - state.current_index)}</div>
            <div className="kpi-foot">Synthetic chronological stream</div>
          </div>
        </div>
      </section>

      <section className="grid-2-1">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Incoming Login Event Stream</h2>
              <div className="card-sub">Most recent events appear at the top</div>
            </div>
          </div>

          <div className="event-feed">
            {state.recent_events.length === 0 ? (
              <div className="empty-state">
                Press <strong>Start Replay</strong> or <strong>Step +1</strong> to begin streaming events.
              </div>
            ) : (
              state.recent_events.map((ev, idx) => (
                <div key={`${ev.event_uid || ev.timestamp}-${idx}`} className={`feed-row ${ev.status}`}>
                  <span className="mono muted" style={{ fontSize: 11.5 }}>
                    {formatTimestamp(ev.timestamp)}
                  </span>
                  <span className="cell-strong">{ev.user}</span>
                  <LoginStatusBadge status={ev.status} />
                  <span className="muted" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {ev.city} · <span className="mono">{ev.ip_address}</span>
                  </span>
                  <span className="muted" style={{ fontSize: 11.5, textAlign: 'right' }}>
                    {ev.auth_method}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Alerts Fired During Replay</h2>
              <div className="card-sub">Click any alert to inspect evidence</div>
            </div>
          </div>

          <div className="incident-list" style={{ maxHeight: 460, overflowY: 'auto' }}>
            {state.alerts.length === 0 ? (
              <div className="empty-state">No suspicious alerts triggered yet.</div>
            ) : (
              state.alerts.map((alert) => {
                const isFresh = recentTriggers.some((t) => t.alert_id === alert.alert_id);
                return (
                  <div
                    key={alert.alert_id}
                    className="incident-mini"
                    style={
                      isFresh
                        ? { borderColor: 'rgba(244, 63, 94, 0.45)' }
                        : undefined
                    }
                    onClick={() => onSelectAlert(alert)}
                  >
                    <div className="incident-mini-top">
                      <RuleTag ruleCode={alert.rule_code} type={alert.type} />
                      <SeverityBadge severity={alert.severity} />
                    </div>
                    <div className="incident-mini-title">
                      {alert.user} — <span className="mono muted" style={{ fontWeight: 400, fontSize: 11.5 }}>{formatTimestamp(alert.time)}</span>
                    </div>
                    <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
                      {alert.reason}
                    </div>
                    <ScoreBar score={alert.risk_score} />
                  </div>
                );
              })
            )}
          </div>
        </div>
      </section>

      {state.incidents.length > 0 && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Emerging Correlated Incidents ({state.incidents.length})</h2>
              <div className="card-sub">Real-time grouping of related alerts by account</div>
            </div>
          </div>
          <div className="grid-3">
            {state.incidents.slice(0, 6).map((inc) => (
              <div key={inc.incident_id} className="incident-mini" style={{ cursor: 'default' }}>
                <div className="incident-mini-top">
                  <span className="mono text-sky" style={{ fontSize: 11.5, fontWeight: 600 }}>
                    {inc.incident_id}
                  </span>
                  <SeverityBadge severity={inc.severity} />
                </div>
                <div className="incident-mini-title">{inc.title}</div>
                <div className="incident-mini-meta" style={{ marginBottom: 6 }}>
                  <span>{inc.user}</span>
                  <span>{inc.alert_count} alert(s)</span>
                </div>
                <ScoreBar score={inc.risk_score} />
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
