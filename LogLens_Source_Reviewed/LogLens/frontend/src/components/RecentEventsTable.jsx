import React, { useState, useEffect } from 'react';
import { ShieldAlert, Search, Filter, ChevronLeft, ChevronRight, CheckCircle2, AlertTriangle } from 'lucide-react';
import SeverityBadge from './SeverityBadge';
import { api } from '../services/api';

export default function RecentEventsTable({ jobId }) {
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [limit] = useState(20);
  const [categoryFilter, setCategoryFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);

  const fetchEvents = async () => {
    if (!jobId) return;
    setLoading(true);
    try {
      const data = await api.getRecentEvents(jobId, {
        limit,
        offset: page * limit,
        category: categoryFilter,
        severity: severityFilter,
        search: searchQuery,
      });
      setEvents(data.events || []);
      setTotal(data.total || 0);
    } catch (err) {
      console.error('Failed to fetch events:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, [jobId, page, categoryFilter, severityFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(0);
    fetchEvents();
  };

  const totalPages = Math.ceil(total / limit);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title">
            <ShieldAlert size={18} color="var(--accent-blue)" /> Suspicious Security Events
          </h3>
          <p className="card-subtitle">
            Detailed log entries flagged by the threat detection engine ({total.toLocaleString()} total flagged).
          </p>
        </div>
      </div>

      {/* Filter Bar */}
      <form onSubmit={handleSearchSubmit} className="table-filter-bar">
        <div style={{ position: 'relative' }}>
          <Search
            size={14}
            style={{ position: 'absolute', left: '10px', top: '10px', color: '#64748b' }}
          />
          <input
            type="text"
            className="filter-input"
            style={{ paddingLeft: '2rem' }}
            placeholder="Search IP, path, reason..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>

        <select
          className="filter-select"
          value={categoryFilter}
          onChange={(e) => {
            setCategoryFilter(e.target.value);
            setPage(0);
          }}
        >
          <option value="">All Categories</option>
          <option value="SQL Injection">SQL Injection</option>
          <option value="Cross-Site Scripting">Cross-Site Scripting</option>
          <option value="Directory Traversal">Directory Traversal</option>
          <option value="Brute Force">Brute Force</option>
        </select>

        <select
          className="filter-select"
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value);
            setPage(0);
          }}
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <button type="submit" className="btn btn-secondary" style={{ padding: '0.45rem 0.9rem' }}>
          Apply Filter
        </button>
      </form>

      {/* Events Table */}
      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Source IP</th>
              <th>Method</th>
              <th>Status</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Detection Reason & Signature</th>
              <th>Requested Path</th>
            </tr>
          </thead>
          <tbody>
            {events.map((ev) => (
              <tr key={ev.id}>
                <td className="mono" style={{ fontSize: '0.75rem', whiteSpace: 'nowrap', color: '#94a3b8' }}>
                  {ev.timestamp}
                </td>
                <td className="mono" style={{ fontWeight: 600, color: 'var(--accent-blue)', whiteSpace: 'nowrap' }}>
                  {ev.ip_address}
                </td>
                <td>
                  <span
                    className="mono"
                    style={{
                      background: '#1e293b',
                      padding: '0.15rem 0.4rem',
                      borderRadius: '4px',
                      fontSize: '0.75rem',
                      fontWeight: 600,
                    }}
                  >
                    {ev.http_method}
                  </span>
                </td>
                <td>
                  <span
                    className="mono"
                    style={{
                      fontWeight: 700,
                      color:
                        ev.status_code === 200
                          ? '#10b981'
                          : ev.status_code >= 500
                          ? '#ef4444'
                          : '#f59e0b',
                    }}
                  >
                    {ev.status_code}
                  </span>
                </td>
                <td>
                  <span style={{ fontSize: '0.8rem', whiteSpace: 'nowrap' }}>
                    {ev.attack_category}
                  </span>
                </td>
                <td>
                  <SeverityBadge severity={ev.severity} />
                </td>
                <td style={{ fontSize: '0.8rem', maxWidth: '320px' }}>
                  <div style={{ color: '#f1f5f9' }}>{ev.detection_reason}</div>
                  {ev.matched_signature && (
                    <span
                      className="mono"
                      style={{
                        fontSize: '0.7rem',
                        color: 'var(--accent-blue)',
                        background: 'rgba(56, 189, 248, 0.1)',
                        padding: '0.1rem 0.3rem',
                        borderRadius: '3px',
                      }}
                    >
                      Sig: {ev.matched_signature}
                    </span>
                  )}
                  {ev.is_potential_success === 1 && (
                    <span
                      style={{
                        marginLeft: '0.4rem',
                        fontSize: '0.7rem',
                        color: '#f59e0b',
                        background: 'rgba(245, 158, 11, 0.15)',
                        border: '1px solid rgba(245, 158, 11, 0.3)',
                        padding: '0.1rem 0.35rem',
                        borderRadius: '3px',
                        fontWeight: 600,
                      }}
                      title="Server responded with HTTP 200 OK. Requires manual verification — does not confirm compromise."
                    >
                      HTTP 200 Indicator (Verify)
                    </span>
                  )}
                </td>
                <td
                  className="mono"
                  style={{
                    fontSize: '0.75rem',
                    color: '#cbd5e1',
                    maxWidth: '240px',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                  title={ev.request_path}
                >
                  {ev.request_path}
                </td>
              </tr>
            ))}
            {events.length === 0 && (
              <tr>
                <td colSpan={8} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-muted)' }}>
                  {loading ? 'Loading events...' : 'No suspicious events found matching criteria.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Bar */}
      {totalPages > 1 && (
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginTop: '1rem',
            fontSize: '0.85rem',
            color: 'var(--text-secondary)',
          }}
        >
          <span>
            Page {page + 1} of {totalPages} ({total} events)
          </span>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: '0.4rem 0.75rem' }}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              disabled={page === 0}
            >
              <ChevronLeft size={16} /> Prev
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: '0.4rem 0.75rem' }}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              disabled={page >= totalPages - 1}
            >
              Next <ChevronRight size={16} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
