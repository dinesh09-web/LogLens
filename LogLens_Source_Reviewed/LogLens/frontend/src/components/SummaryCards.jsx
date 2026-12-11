import React from 'react';
import { FileText, ShieldAlert, Users, Layers, AlertCircle } from 'lucide-react';

export default function SummaryCards({ summary }) {
  if (!summary) return null;

  const totalLines = summary.total_lines || 0;
  const totalSuspicious = summary.total_suspicious || 0;
  const uniqueIps = summary.unique_ips || 0;
  const uniqueCategories = summary.unique_categories || 0;
  const potentialIndicators = summary.potential_indicators || summary.potential_compromises || 0;
  const blockedAttempts = summary.blocked_attempts || (totalSuspicious - potentialIndicators);

  return (
    <div className="summary-grid">
      {/* Total Entries Card */}
      <div className="stat-card blue">
        <div className="stat-icon">
          <FileText size={22} />
        </div>
        <div className="stat-info">
          <span className="stat-label">Total Log Entries</span>
          <span className="stat-value">{totalLines.toLocaleString()}</span>
          <span className="stat-detail">
            {summary.valid_lines?.toLocaleString() || 0} valid / {summary.invalid_lines?.toLocaleString() || 0} malformed
          </span>
        </div>
      </div>

      {/* Suspicious Events Card */}
      <div className="stat-card red">
        <div className="stat-icon">
          <ShieldAlert size={22} />
        </div>
        <div className="stat-info">
          <span className="stat-label">Suspicious Attempts</span>
          <span className="stat-value">{totalSuspicious.toLocaleString()}</span>
          <span className="stat-detail">
            {summary.severity_breakdown?.Critical || 0} Crit / {summary.severity_breakdown?.High || 0} High / {summary.severity_breakdown?.Medium || 0} Med
          </span>
        </div>
      </div>

      {/* Unique IPs Card */}
      <div className="stat-card amber">
        <div className="stat-icon">
          <Users size={22} />
        </div>
        <div className="stat-info">
          <span className="stat-label">Unique Threat IPs</span>
          <span className="stat-value">{uniqueIps.toLocaleString()}</span>
          <span className="stat-detail">Distinct attacking addresses</span>
        </div>
      </div>

      {/* Attack Categories Card */}
      <div className="stat-card purple">
        <div className="stat-icon">
          <Layers size={22} />
        </div>
        <div className="stat-info">
          <span className="stat-label">Attack Categories</span>
          <span className="stat-value">{uniqueCategories}</span>
          <span className="stat-detail">Distinct threat vectors</span>
        </div>
      </div>

      {/* HTTP 200 Indicators Card (Explicitly NOT claimed as confirmed compromises) */}
      <div className="stat-card amber">
        <div className="stat-icon">
          <AlertCircle size={22} />
        </div>
        <div className="stat-info">
          <span className="stat-label">HTTP 200 Indicators</span>
          <span className="stat-value" style={{ color: potentialIndicators > 0 ? '#f59e0b' : '#10b981' }}>
            {potentialIndicators.toLocaleString()}
          </span>
          <span className="stat-detail" title="An HTTP 200 on an attack URL is an indicator for investigation, not proof of exploit success.">
            Probes returning 200 OK (Requires Verification)
          </span>
        </div>
      </div>
    </div>
  );
}
