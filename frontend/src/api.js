const PROD_API_BASE_URL = 'https://nightwatch-ai-d4sg.onrender.com';

const rawApiBase = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');

export const API_BASE = rawApiBase || (import.meta.env.PROD ? PROD_API_BASE_URL : '');

async function request(path, options = {}) {
  const url = `${API_BASE}${path}`;
  const res = await fetch(url, {
    headers: {
      ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text || 'Unexpected response format' };
  }

  if (!res.ok) {
    const detail = data?.detail;
    const message =
      typeof detail === 'string'
        ? detail
        : detail?.message || `Request failed (${res.status})`;
    const err = new Error(message);
    err.status = res.status;
    err.payload = data;
    throw err;
  }

  return data;
}

export const api = {
  health: () => request('/health'),
  getConfig: () => request('/api/config'),
  getDashboard: () => request('/api/stats/dashboard'),

  getEvents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    return request(`/api/events?${qs.toString()}`);
  },

  uploadCsv: (file, replaceExisting = false) => {
    const form = new FormData();
    form.append('file', file);
    return request(`/api/upload/csv?replace_existing=${replaceExisting}`, {
      method: 'POST',
      body: form,
    });
  },

  resetSampleDataset: () =>
    request('/api/dataset/reset-sample', { method: 'POST' }),

  runDetection: (params = {}) =>
    request('/api/detect/run', {
      method: 'POST',
      body: JSON.stringify(params),
    }),

  getAlerts: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    return request(`/api/alerts?${qs.toString()}`);
  },

  getAlert: (alertId) => request(`/api/alerts/${encodeURIComponent(alertId)}`),

  getIncidents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    return request(`/api/incidents?${qs.toString()}`);
  },

  getIncident: (incidentId) =>
    request(`/api/incidents/${encodeURIComponent(incidentId)}`),

  updateIncident: (incidentId, status, analystNote) =>
    request(`/api/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'PATCH',
      body: JSON.stringify({
        status,
        analyst_note: analystNote,
      }),
    }),

  replayState: () => request('/api/replay/state'),
  replayStart: (speedMs = 800) =>
    request('/api/replay/start', {
      method: 'POST',
      body: JSON.stringify({ speed_ms: speedMs }),
    }),
  replayPause: () => request('/api/replay/pause', { method: 'POST' }),
  replayReset: () => request('/api/replay/reset', { method: 'POST' }),
  replayStep: (steps = 1) =>
    request('/api/replay/step', {
      method: 'POST',
      body: JSON.stringify({ steps }),
    }),
};
