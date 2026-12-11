import React from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { Clock } from 'lucide-react';

const CATEGORY_COLORS = {
  'SQL Injection': '#ef4444',
  'Cross-Site Scripting': '#f97316',
  'Directory Traversal': '#a855f7',
  'Brute Force': '#38bdf8',
};

const DEFAULT_COLOR = '#10b981';

const CustomTooltip = ({ active, payload, label }) => {
  if (active && payload && payload.length) {
    return (
      <div
        style={{
          background: '#0f172a',
          border: '1px solid #334155',
          borderRadius: '8px',
          padding: '0.75rem 1rem',
          boxShadow: '0 4px 12px rgba(0, 0, 0, 0.5)',
          fontSize: '0.8rem',
        }}
      >
        <div style={{ color: '#94a3b8', marginBottom: '0.5rem', fontWeight: 600 }}>
          {label}
        </div>
        {payload.map((entry, index) => (
          <div
            key={`item-${index}`}
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '1rem',
              color: entry.color,
              marginBottom: '0.2rem',
            }}
          >
            <span>{entry.name}:</span>
            <span style={{ fontWeight: 700, color: '#f1f5f9' }}>{entry.value}</span>
          </div>
        ))}
      </div>
    );
  }
  return null;
};

export default function AttackTimelineChart({ timelineData }) {
  if (!timelineData || !timelineData.timeline || timelineData.timeline.length === 0) {
    return (
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Clock size={18} color="var(--accent-blue)" /> Attack Timeline (Hourly Frequency)
          </h3>
        </div>
        <div className="empty-state">
          <p>No timeline data available for this log file.</p>
        </div>
      </div>
    );
  }

  const { timeline, categories } = timelineData;

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title">
            <Clock size={18} color="var(--accent-blue)" /> Attack Activity Timeline
          </h3>
          <p className="card-subtitle">
            Temporal distribution of suspicious security events grouped by hour.
          </p>
        </div>
      </div>

      <div className="chart-container">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={timeline} margin={{ top: 10, right: 30, left: 0, bottom: 0 }}>
            <defs>
              {categories.map((cat, i) => {
                const color = CATEGORY_COLORS[cat] || DEFAULT_COLOR;
                return (
                  <linearGradient key={cat} id={`grad-${i}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={color} stopOpacity={0.7} />
                    <stop offset="95%" stopColor={color} stopOpacity={0.05} />
                  </linearGradient>
                );
              })}
            </defs>

            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis
              dataKey="time"
              stroke="#64748b"
              fontSize={11}
              tickLine={false}
              tickFormatter={(t) => (t && t.length > 11 ? t.slice(11, 16) : t)}
            />
            <YAxis stroke="#64748b" fontSize={11} tickLine={false} />
            <Tooltip content={<CustomTooltip />} />
            <Legend
              wrapperStyle={{ paddingTop: '10px', fontSize: '0.8rem' }}
              iconType="circle"
            />

            {categories.map((cat, i) => {
              const color = CATEGORY_COLORS[cat] || DEFAULT_COLOR;
              return (
                <Area
                  key={cat}
                  type="monotone"
                  dataKey={cat}
                  name={cat}
                  stroke={color}
                  strokeWidth={2}
                  fillOpacity={1}
                  fill={`url(#grad-${i})`}
                  stackId="1"
                />
              );
            })}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
