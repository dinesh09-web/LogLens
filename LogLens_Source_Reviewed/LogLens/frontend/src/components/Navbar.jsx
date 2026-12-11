import React from 'react';
import { Shield, Activity, Terminal } from 'lucide-react';

export default function Navbar({ backendStatus }) {
  return (
    <nav className="navbar">
      <div className="nav-brand">
        <Shield className="nav-icon" />
        <div>
          <div className="nav-title">
            LogLens
            <span className="nav-badge">SIEM-Lite</span>
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
            Simplified Security Log Analysis for SysAdmins
          </div>
        </div>
      </div>

      <div className="nav-status">
        <div className="status-indicator">
          <div
            className="status-dot"
            style={{
              backgroundColor: backendStatus ? 'var(--accent-green)' : 'var(--accent-red)',
              boxShadow: backendStatus
                ? '0 0 8px var(--accent-green)'
                : '0 0 8px var(--accent-red)',
            }}
          />
          <span>{backendStatus ? 'Backend Connected' : 'Connecting to API...'}</span>
        </div>
      </div>
    </nav>
  );
}
