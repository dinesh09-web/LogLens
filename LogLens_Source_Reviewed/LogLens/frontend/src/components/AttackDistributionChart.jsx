import React from 'react';
import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { PieChart as PieIcon } from 'lucide-react';

const COLORS = ['#ef4444', '#f97316', '#a855f7', '#38bdf8', '#10b981', '#ec4899'];

const CustomTooltip = ({ active, payload }) => {
  if (active && payload && payload.length) {
    const data = payload[0];
    return (
      <div
        style={{
          background: '#0f172a',
          border: '1px solid #334155',
          borderRadius: '8px',
          padding: '0.6rem 0.85rem',
          boxShadow: '0 4px 12px rgba(0, 0, 0, 0.5)',
          fontSize: '0.8rem',
        }}
      >
        <div style={{ color: data.payload.fill, fontWeight: 700, marginBottom: '0.2rem' }}>
          {data.name}
        </div>
        <div style={{ color: '#f1f5f9' }}>
          Count: <strong>{data.value}</strong>
        </div>
      </div>
    );
  }
  return null;
};

export default function AttackDistributionChart({ distributionData }) {
  if (!distributionData || distributionData.length === 0) {
    return (
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <PieIcon size={18} color="var(--accent-blue)" /> Attack Category Distribution
          </h3>
        </div>
        <div className="empty-state">
          <p>No distribution data available.</p>
        </div>
      </div>
    );
  }

  const total = distributionData.reduce((acc, curr) => acc + curr.count, 0);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title">
            <PieIcon size={18} color="var(--accent-blue)" /> Attack Distribution
          </h3>
          <p className="card-subtitle">
            Share of detected threat categories ({total} total).
          </p>
        </div>
      </div>

      <div className="chart-container">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={distributionData}
              cx="50%"
              cy="45%"
              innerRadius={55}
              outerRadius={85}
              paddingAngle={3}
              dataKey="count"
              nameKey="category"
            >
              {distributionData.map((entry, index) => (
                <Cell
                  key={`cell-${index}`}
                  fill={COLORS[index % COLORS.length]}
                  stroke="#0f172a"
                  strokeWidth={2}
                />
              ))}
            </Pie>
            <Tooltip content={<CustomTooltip />} />
            <Legend
              layout="horizontal"
              align="center"
              verticalAlign="bottom"
              wrapperStyle={{ fontSize: '0.8rem', paddingTop: '10px' }}
              formatter={(value, entry) => (
                <span style={{ color: '#cbd5e1' }}>
                  {value} ({entry.payload.count})
                </span>
              )}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
