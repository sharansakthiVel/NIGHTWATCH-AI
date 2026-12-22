import React, { useState } from 'react';

export function ActivityBarChart({ data = [], height = 220, highlightRange = null }) {
  const [hovered, setHovered] = useState(null);

  if (!data.length) {
    return <div className="chart-empty">No activity data available yet.</div>;
  }

  const maxVal = Math.max(
    1,
    ...data.map((d) => (d.success || 0) + (d.failed || 0))
  );
  const padTop = 20;
  const padBottom = 34;
  const padLeft = 36;
  const padRight = 14;
  const viewW = 760;
  const viewH = height;
  const plotW = viewW - padLeft - padRight;
  const plotH = viewH - padTop - padBottom;
  const barGap = data.length > 14 ? 4 : 18;
  const barW = Math.max(8, plotW / data.length - barGap);

  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => Math.round(maxVal * t));

  return (
    <div className="chart-container">
      <svg
        viewBox={`0 0 ${viewW} ${viewH}`}
        className="chart-svg"
        role="img"
        aria-label="Login activity chart"
      >
        {highlightRange && (
          <rect
            x={padLeft + (highlightRange[0] / data.length) * plotW}
            y={padTop}
            width={((highlightRange[1] - highlightRange[0] + 1) / data.length) * plotW}
            height={plotH}
            fill="rgba(245, 158, 11, 0.08)"
            stroke="rgba(245, 158, 11, 0.28)"
            strokeDasharray="4 4"
            rx="4"
          />
        )}

        {ticks.map((tick, idx) => {
          const y = padTop + plotH - (tick / maxVal) * plotH;
          return (
            <g key={`${tick}-${idx}`}>
              <line
                x1={padLeft}
                y1={y}
                x2={viewW - padRight}
                y2={y}
                stroke="rgba(148, 163, 184, 0.1)"
                strokeDasharray="3 4"
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                className="chart-axis-text"
              >
                {tick}
              </text>
            </g>
          );
        })}

        {data.map((d, idx) => {
          const total = (d.success || 0) + (d.failed || 0);
          const x = padLeft + idx * (plotW / data.length) + barGap / 2;
          const successH = ((d.success || 0) / maxVal) * plotH;
          const failedH = ((d.failed || 0) / maxVal) * plotH;
          const successY = padTop + plotH - successH;
          const failedY = successY - failedH;
          const label = d.label || d.date?.slice(5) || '';
          const showLabel = data.length <= 12 || idx % 2 === 0;
          const isHovered = hovered === idx;

          return (
            <g
              key={label + idx}
              onMouseEnter={() => setHovered(idx)}
              onMouseLeave={() => setHovered(null)}
              style={{ cursor: 'pointer' }}
            >
              {isHovered && (
                <rect
                  x={x - 3}
                  y={padTop}
                  width={barW + 6}
                  height={plotH}
                  fill="rgba(56, 189, 248, 0.06)"
                  rx="4"
                />
              )}
              {successH > 0 && (
                <rect
                  x={x}
                  y={successY}
                  width={barW}
                  height={successH}
                  rx="2.5"
                  fill={isHovered ? '#34d399' : '#10b981'}
                  opacity={hovered !== null && !isHovered ? 0.55 : 0.9}
                />
              )}
              {failedH > 0 && (
                <rect
                  x={x}
                  y={failedY}
                  width={barW}
                  height={failedH}
                  rx="2.5"
                  fill={isHovered ? '#fb7185' : '#f43f5e'}
                  opacity={hovered !== null && !isHovered ? 0.55 : 0.95}
                />
              )}
              {d.alerts > 0 && (
                <circle
                  cx={x + barW / 2}
                  cy={Math.max(padTop + 6, failedY - 7)}
                  r="3.2"
                  fill="#f59e0b"
                  stroke="#0d1422"
                  strokeWidth="1.2"
                />
              )}
              {showLabel && (
                <text
                  x={x + barW / 2}
                  y={viewH - 12}
                  textAnchor="middle"
                  className="chart-axis-text"
                >
                  {label}
                </text>
              )}
              <title>
                {`${label}: ${total} logins (${d.success || 0} success, ${d.failed || 0} failed, ${d.alerts || 0} alerts)`}
              </title>
            </g>
          );
        })}
      </svg>

      <div className="chart-legend-row">
        <div className="chart-legend">
          <span className="legend-item">
            <span className="legend-swatch swatch-success" />
            Successful
          </span>
          <span className="legend-item">
            <span className="legend-swatch swatch-failed" />
            Failed
          </span>
          <span className="legend-item">
            <span className="legend-dot-alert" />
            Alert Triggered
          </span>
          {highlightRange && (
            <span className="legend-item">
              <span className="legend-swatch swatch-window" />
              Unusual Hours (01:00–04:00)
            </span>
          )}
        </div>
        {hovered !== null && data[hovered] && (
          <div className="chart-hover-readout">
            <strong>{data[hovered].label || data[hovered].date}</strong>:{' '}
            <span className="text-emerald">{data[hovered].success || 0} ok</span> ·{' '}
            <span className="text-rose">{data[hovered].failed || 0} failed</span> ·{' '}
            <span className="text-amber">{data[hovered].alerts || 0} alerts</span>
          </div>
        )}
      </div>
    </div>
  );
}

export function DonutChart({ segments = [], centerLabel = 'Alerts' }) {
  const total = segments.reduce((acc, s) => acc + (s.count || 0), 0);
  const size = 168;
  const stroke = 20;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;

  const chartSegments = segments.reduce((acc, seg) => {
    const prevOffset = acc.length ? acc[acc.length - 1].nextOffset : 0;
    const frac = total > 0 ? (seg.count || 0) / total : 0;
    const dash = frac * circumference;
    acc.push({
      ...seg,
      frac,
      dash,
      offset: -prevOffset,
      nextOffset: prevOffset + dash,
    });
    return acc;
  }, []);

  return (
    <div className="donut-layout">
      <div className="donut-svg-wrap">
        <svg viewBox={`0 0 ${size} ${size}`} className="donut-svg">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.1)"
            strokeWidth={stroke}
          />
          {total > 0 &&
            chartSegments.map((seg) => (
              <circle
                key={seg.label}
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth={stroke}
                strokeDasharray={`${seg.dash} ${circumference}`}
                strokeDashoffset={seg.offset}
                transform={`rotate(-90 ${size / 2} ${size / 2})`}
                style={{ transition: 'stroke-dasharray 0.35s ease' }}
              >
                <title>{`${seg.label}: ${seg.count} (${Math.round(seg.frac * 100)}%)`}</title>
              </circle>
            ))}
        </svg>
        <div className="donut-center">
          <span className="donut-center-num">{total}</span>
          <span className="donut-center-lbl">{centerLabel}</span>
        </div>
      </div>

      <div className="donut-legend">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round(((seg.count || 0) / total) * 100) : 0;
          return (
            <div key={seg.label} className="donut-legend-row">
              <div className="donut-legend-left">
                <span className="legend-swatch" style={{ backgroundColor: seg.color }} />
                <span>{seg.label}</span>
              </div>
              <div className="donut-legend-right">
                <span className="mono">{seg.count}</span>
                <span className="muted">{pct}%</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function HorizontalBarList({ items = [], color = '#38bdf8', suffix = '' }) {
  const maxVal = Math.max(1, ...items.map((i) => i.value || 0));
  if (!items.length) {
    return <div className="chart-empty">No data available.</div>;
  }
  return (
    <div className="hbar-list">
      {items.map((item) => {
        const pct = ((item.value || 0) / maxVal) * 100;
        return (
          <div key={item.label} className="hbar-row">
            <div className="hbar-meta">
              <span className="hbar-label">{item.label}</span>
              <span className="hbar-value mono">
                {item.displayValue ?? `${item.value}${suffix}`}
              </span>
            </div>
            <div className="hbar-track">
              <div
                className="hbar-fill"
                style={{ width: `${Math.max(2, pct)}%`, backgroundColor: item.color || color }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
