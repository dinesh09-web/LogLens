import React, { useState } from 'react';
import { Users, Search, ShieldAlert, CheckCircle } from 'lucide-react';
import SeverityBadge from './SeverityBadge';

export default function TopAttackersTable({ attackers }) {
  const [searchTerm, setSearchTerm] = useState('');

  if (!attackers || attackers.length === 0) {
    return (
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Users size={18} color="var(--accent-blue)" /> Top Attacking IP Addresses
          </h3>
        </div>
        <div className="empty-state">
          <p>No threat IP addresses recorded.</p>
        </div>
      </div>
    );
  }

  const filtered = attackers.filter((a) =>
    a.ip_address.toLowerCase().includes(searchTerm.toLowerCase()) ||
    (a.top_category && a.top_category.toLowerCase().includes(searchTerm.toLowerCase()))
  );

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title">
            <Users size={18} color="var(--accent-blue)" /> Top Threat Actors
          </h3>
          <p className="card-subtitle">
            IP addresses ranked by frequency of flagged suspicious requests.
          </p>
        </div>

        <div style={{ position: 'relative', width: '220px' }}>
          <Search
            size={14}
            style={{ position: 'absolute', left: '10px', top: '10px', color: '#64748b' }}
          />
          <input
            type="text"
            className="filter-input"
            style={{ width: '100%', paddingLeft: '2rem' }}
            placeholder="Search IP or category..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
          />
        </div>
      </div>

      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>IP Address</th>
              <th>Suspicious Requests</th>
              <th>Primary Attack Vector</th>
              <th>Max Severity</th>
              <th>HTTP 200 Responses (Verify)</th>
              <th>Last Observed</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((att, idx) => (
              <tr key={idx}>
                <td className="mono" style={{ fontWeight: 600, color: 'var(--accent-blue)' }}>
                  {att.ip_address}
                </td>
                <td style={{ fontWeight: 700 }}>
                  {att.request_count.toLocaleString()}
                </td>
                <td>
                  <span
                    style={{
                      background: 'rgba(56, 189, 248, 0.08)',
                      padding: '0.2rem 0.5rem',
                      borderRadius: '4px',
                      fontSize: '0.8rem',
                    }}
                  >
                    {att.top_category || 'N/A'}
                  </span>
                </td>
                <td>
                  <SeverityBadge severity={att.max_severity} />
                </td>
                <td>
                  {(att.http_200_count || att.potential_success_count) > 0 ? (
                    <span style={{ color: '#f59e0b', fontWeight: 600 }}>
                      {att.http_200_count || att.potential_success_count} probe(s) (200 OK)
                    </span>
                  ) : (
                    <span style={{ color: 'var(--text-muted)' }}>0 (Blocked / Error)</span>
                  )}
                </td>
                <td className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                  {att.last_seen || 'N/A'}
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-muted)' }}>
                  No attackers match your search term.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
