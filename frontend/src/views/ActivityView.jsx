import React, { useMemo, useRef, useState } from 'react';
import {
  CheckCircleIcon,
  RotateCcwIcon,
  SearchIcon,
  UploadIcon,
} from '../components/Icons';
import { formatTimestamp, LoginStatusBadge } from '../components/Badges';

export function ActivityView({
  events = [],
  totalEvents = 0,
  onUploadCsv,
  onResetSample,
  busy,
}) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [replaceExisting, setReplaceExisting] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [uploadReport, setUploadReport] = useState(null);
  const [uploadError, setUploadError] = useState(null);
  const fileRef = useRef(null);

  const handleFile = async (file) => {
    if (!file) return;
    setUploadError(null);
    setUploadReport(null);
    try {
      const result = await onUploadCsv(file, replaceExisting);
      setUploadReport(result);
    } catch (err) {
      setUploadError(err.message);
    } finally {
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((e) => {
      if (statusFilter !== 'ALL' && e.status !== statusFilter) return false;
      if (!q) return true;
      return (
        e.user.toLowerCase().includes(q) ||
        (e.city || '').toLowerCase().includes(q) ||
        (e.ip_address || '').toLowerCase().includes(q) ||
        (e.department || '').toLowerCase().includes(q) ||
        (e.device || '').toLowerCase().includes(q)
      );
    });
  }, [events, search, statusFilter]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div
        className={`upload-zone ${dragging ? 'dragging' : ''}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const f = e.dataTransfer.files?.[0];
          if (f) handleFile(f);
        }}
      >
        <div className="upload-info">
          <div className="upload-icon-box">
            <UploadIcon size={20} />
          </div>
          <div>
            <strong style={{ fontSize: 14 }}>Upload Synthetic Login CSV</strong>
            <div className="card-sub">
              Required columns: <span className="mono">user, timestamp, status</span> · Optional:{' '}
              <span className="mono">ip_address, city, country, device, department, auth_method</span>{' '}
              (max 5 MB)
            </div>
          </div>
        </div>

        <div className="toolbar">
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5, color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={replaceExisting}
              onChange={(e) => setReplaceExisting(e.target.checked)}
            />
            Replace existing records
          </label>
          <input
            ref={fileRef}
            type="file"
            accept=".csv,text/csv"
            style={{ display: 'none' }}
            onChange={(e) => handleFile(e.target.files?.[0])}
          />
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => fileRef.current?.click()}
          >
            <UploadIcon size={14} />
            {busy ? 'Processing...' : 'Select CSV File'}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            onClick={async () => {
              setUploadError(null);
              setUploadReport(null);
              await onResetSample();
            }}
          >
            <RotateCcwIcon size={14} />
            Reload Sample Data
          </button>
        </div>
      </div>

      {uploadError && <div className="error-banner">{uploadError}</div>}

      {uploadReport && (
        <div className="notice-box" style={{ backgroundColor: 'var(--emerald-dim)', borderColor: 'rgba(16, 185, 129, 0.35)', color: '#a7f3d0' }}>
          <CheckCircleIcon size={16} />
          <span>
            Processed <strong>{uploadReport.filename}</strong>: {uploadReport.inserted} new event(s)
            inserted, {uploadReport.duplicates} duplicate(s) skipped, {uploadReport.rejected_rows} invalid
            row(s) rejected. Detection updated:{' '}
            <strong>{uploadReport.detection?.alerts_saved ?? 0} alert(s)</strong>,{' '}
            <strong>{uploadReport.detection?.incidents_correlated ?? 0} incident(s)</strong>.
          </span>
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">
              Login Activity Log ({filtered.length} shown · {totalEvents} total in database)
            </h2>
            <div className="card-sub">Searchable authentication records stored in SQLite</div>
          </div>
        </div>

        <div className="toolbar">
          <div className="input-wrap">
            <SearchIcon size={15} />
            <input
              type="text"
              className="input"
              placeholder="Search user, city, IP address, department, or device..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter login status"
          >
            <option value="ALL">All Outcomes</option>
            <option value="success">Success Only</option>
            <option value="failed">Failed Only</option>
          </select>
        </div>

        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>User</th>
                <th>Status</th>
                <th>City / Country</th>
                <th>IP Address</th>
                <th>Department</th>
                <th>Auth Method</th>
                <th>Device</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8}>
                    <div className="empty-state">No login records match your filter.</div>
                  </td>
                </tr>
              ) : (
                filtered.map((ev) => (
                  <tr key={ev.id || ev.event_uid}>
                    <td className="mono nowrap muted">{formatTimestamp(ev.timestamp)}</td>
                    <td className="cell-strong">{ev.user}</td>
                    <td>
                      <LoginStatusBadge status={ev.status} />
                    </td>
                    <td>
                      {ev.city}
                      {ev.country && ev.country !== 'Unknown' ? `, ${ev.country}` : ''}
                    </td>
                    <td className="mono">{ev.ip_address}</td>
                    <td>{ev.department}</td>
                    <td className="muted">{ev.auth_method}</td>
                    <td className="muted" style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {ev.device}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
