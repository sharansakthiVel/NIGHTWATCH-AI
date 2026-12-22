import React, { useCallback, useEffect, useState } from 'react';
import { api, API_BASE } from './api';
import {
  ActivityIcon,
  AlertTriangleIcon,
  BarChartIcon,
  DashboardIcon,
  LayersIcon,
  MenuIcon,
  PlayCircleIcon,
  RefreshIcon,
  ShieldIcon,
} from './components/Icons';
import { AlertDrawer } from './components/AlertDrawer';
import { OverviewView } from './views/OverviewView';
import { AlertsView } from './views/AlertsView';
import { IncidentsView } from './views/IncidentsView';
import { ReplayView } from './views/ReplayView';
import { ActivityView } from './views/ActivityView';
import { AnalyticsView } from './views/AnalyticsView';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview Dashboard', icon: DashboardIcon },
  { id: 'alerts', label: 'Security Alerts', icon: AlertTriangleIcon },
  { id: 'incidents', label: 'Incident Investigation', icon: LayersIcon },
  { id: 'replay', label: 'Live Attack Replay', icon: PlayCircleIcon },
  { id: 'activity', label: 'Login Activity', icon: ActivityIcon },
  { id: 'analytics', label: 'Analytics & Stats', icon: BarChartIcon },
];

const VIEW_META = {
  overview: {
    title: 'Security Operations Overview',
    subtitle: 'Real-time threat posture across synthetic employee authentication logs',
  },
  alerts: {
    title: 'Security Alerts Console',
    subtitle: 'Brute-force, geographical anomaly, and unusual-hours alerts with explainability',
  },
  incidents: {
    title: 'Incident Investigation',
    subtitle: 'Correlated multi-alert timelines, evidence preservation, and analyst triage',
  },
  replay: {
    title: 'Live Attack Replay',
    subtitle: 'Interactive synthetic event simulation demonstrating real-time rule discovery',
  },
  activity: {
    title: 'Login Activity & CSV Ingestion',
    subtitle: 'Inspect stored authentication events or upload validated CSV log files',
  },
  analytics: {
    title: 'Analytics & Statistics',
    subtitle: 'Temporal login distribution, risk exposure leaderboard, and rule thresholds',
  },
};

function App() {
  const [activeView, setActiveView] = useState('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [health, setHealth] = useState(null);
  const [config, setConfig] = useState(null);
  const [dashboard, setDashboard] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [events, setEvents] = useState([]);
  const [eventsTotal, setEventsTotal] = useState(0);

  const [selectedAlert, setSelectedAlert] = useState(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);
  const [incidentFilterUser, setIncidentFilterUser] = useState(null);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [apiError, setApiError] = useState(null);
  const [toast, setToast] = useState(null);

  const showToast = useCallback((message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => {
      setToast((curr) => (curr?.message === message ? null : curr));
    }, 3600);
  }, []);

  const refreshAll = useCallback(async () => {
    setApiError(null);
    try {
      const [h, cfg, dash, al, inc, ev] = await Promise.all([
        api.health(),
        api.getConfig(),
        api.getDashboard(),
        api.getAlerts({ sort_by: 'risk_score', sort_order: 'desc' }),
        api.getIncidents(),
        api.getEvents({ limit: 250, order: 'desc' }),
      ]);
      setHealth(h);
      setConfig(cfg);
      setDashboard(dash);
      setAlerts(al.alerts || []);
      setIncidents(inc.incidents || []);
      setEvents(ev.events || []);
      setEventsTotal(ev.total || 0);
    } catch (err) {
      setHealth(null);
      setApiError(
        err.message ||
          `Unable to connect to NIGHTWATCH AI backend API${API_BASE ? ` (${API_BASE})` : ''}.`
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleNavigate = (viewId) => {
    setActiveView(viewId);
    setMobileNavOpen(false);
  };

  const handleRunDetection = async () => {
    setBusy(true);
    try {
      const res = await api.runDetection();
      await refreshAll();
      showToast(
        `Detection complete: ${res.alerts_saved} alert(s), ${res.incidents_correlated} incident(s).`,
        'success'
      );
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleUploadCsv = async (file, replaceExisting) => {
    setBusy(true);
    try {
      const result = await api.uploadCsv(file, replaceExisting);
      await refreshAll();
      showToast(
        `Uploaded ${result.inserted} event(s) from ${result.filename}.`,
        'success'
      );
      return result;
    } finally {
      setBusy(false);
    }
  };

  const handleResetSample = async () => {
    setBusy(true);
    try {
      await api.resetSampleDataset();
      await refreshAll();
      showToast('Synthetic sample dataset reloaded and analyzed.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateIncident = async (incidentId, status, note) => {
    try {
      await api.updateIncident(incidentId, status, note);
      await refreshAll();
      showToast(`Incident ${incidentId} updated to '${status}'.`, 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  const handleOpenIncident = (incidentId) => {
    setIncidentFilterUser(null);
    setSelectedIncidentId(incidentId);
    setActiveView('incidents');
  };

  const handleJumpToUserIncidents = (username) => {
    setSelectedAlert(null);
    setIncidentFilterUser(username);
    setSelectedIncidentId(null);
    setActiveView('incidents');
  };

  const meta = VIEW_META[activeView] || VIEW_META.overview;
  const criticalCount = dashboard?.kpis?.critical_alerts || 0;

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNavOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark">
            <ShieldIcon size={20} />
          </div>
          <div>
            <div className="brand-title">NIGHTWATCH AI</div>
            <div className="brand-sub">Login Threat Monitor</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${isActive ? 'active' : ''}`}
                onClick={() => handleNavigate(item.id)}
              >
                <Icon size={17} />
                <span>{item.label}</span>
                {item.id === 'alerts' && alerts.length > 0 && (
                  <span className={`nav-pill ${criticalCount > 0 ? '' : 'neutral'}`}>
                    {alerts.length}
                  </span>
                )}
                {item.id === 'incidents' && incidents.length > 0 && (
                  <span className="nav-pill neutral">{incidents.length}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="sim-tag">
            <strong>Simulation Mode</strong>
            <br />
            Synthetic company login data only. No real accounts or destructive actions.
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="icon-btn mobile-menu-btn"
              onClick={() => setMobileNavOpen((v) => !v)}
              aria-label="Toggle navigation"
            >
              <MenuIcon size={18} />
            </button>
            <div>
              <h1 className="topbar-title">{meta.title}</h1>
              <div className="topbar-subtitle">{meta.subtitle}</div>
            </div>
          </div>

          <div className="topbar-right">
            <span className="status-chip">
              <span className={`status-dot ${health ? 'pulse' : 'offline'}`} />
              <span>{health ? 'API Online' : 'API Offline'}</span>
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={refreshAll}
              disabled={busy}
            >
              <RefreshIcon size={14} />
              Refresh
            </button>
          </div>
        </header>

        <main className="content">
          {apiError && (
            <div className="error-banner">
              <strong>Backend Connection Error:</strong> {apiError}. Ensure the FastAPI backend is reachable at{' '}
              <span className="mono">{API_BASE || 'the configured Vite proxy target'}</span>.
            </div>
          )}

          {loading ? (
            <div className="card">
              <div className="empty-state">Connecting to NIGHTWATCH AI telemetry...</div>
            </div>
          ) : (
            <>
              {activeView === 'overview' && (
                <OverviewView
                  dashboard={dashboard}
                  onSelectAlert={setSelectedAlert}
                  onNavigate={handleNavigate}
                  onOpenIncident={handleOpenIncident}
                />
              )}
              {activeView === 'alerts' && (
                <AlertsView
                  alerts={alerts}
                  onSelectAlert={setSelectedAlert}
                  onRunDetection={handleRunDetection}
                  busy={busy}
                />
              )}
              {activeView === 'incidents' && (
                <IncidentsView
                  incidents={incidents}
                  alerts={alerts}
                  selectedIncidentId={selectedIncidentId}
                  onSelectIncidentId={setSelectedIncidentId}
                  onUpdateIncident={handleUpdateIncident}
                  onSelectAlert={setSelectedAlert}
                  filterUser={incidentFilterUser}
                  onClearFilterUser={() => setIncidentFilterUser(null)}
                />
              )}
              {activeView === 'replay' && (
                <ReplayView onSelectAlert={setSelectedAlert} onToast={showToast} />
              )}
              {activeView === 'activity' && (
                <ActivityView
                  events={events}
                  totalEvents={eventsTotal}
                  onUploadCsv={handleUploadCsv}
                  onResetSample={handleResetSample}
                  busy={busy}
                />
              )}
              {activeView === 'analytics' && (
                <AnalyticsView dashboard={dashboard} config={config} />
              )}
            </>
          )}
        </main>
      </div>

      <AlertDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onJumpToUserIncidents={handleJumpToUserIncidents}
      />

      {toast && (
        <div className={`toast ${toast.type}`} role="status">
          {toast.message}
        </div>
      )}
    </div>
  );
}

export default App;
