import React, { useState, useEffect, useRef } from 'react';
import Navbar from './components/Navbar';
import UploadSection from './components/UploadSection';
import SummaryCards from './components/SummaryCards';
import AttackTimelineChart from './components/AttackTimelineChart';
import AttackDistributionChart from './components/AttackDistributionChart';
import TopAttackersTable from './components/TopAttackersTable';
import RecentEventsTable from './components/RecentEventsTable';
import GeoIPMap from './components/GeoIPMap';
import ExportButtons from './components/ExportButtons';
import { api } from './services/api';
import { Shield, Sparkles, CheckCircle, AlertOctagon } from 'lucide-react';

export default function App() {
  const [backendConnected, setBackendConnected] = useState(false);
  const [activeJobId, setActiveJobId] = useState(null);
  const [jobStatus, setJobStatus] = useState(null);
  const [summary, setSummary] = useState(null);
  const [timelineData, setTimelineData] = useState(null);
  const [distributionData, setDistributionData] = useState(null);
  const [topAttackers, setTopAttackers] = useState([]);
  const [pollError, setPollError] = useState('');

  const pollIntervalRef = useRef(null);

  // Check health on mount
  useEffect(() => {
    const checkBackend = async () => {
      try {
        await api.checkHealth();
        setBackendConnected(true);
      } catch (err) {
        setBackendConnected(false);
      }
    };
    checkBackend();
    const timer = setInterval(checkBackend, 15000);
    return () => clearInterval(timer);
  }, []);

  // Poll active job status
  useEffect(() => {
    if (!activeJobId) return;

    const fetchStatus = async () => {
      try {
        const job = await api.getJobStatus(activeJobId);
        setJobStatus(job);

        if (job.status === 'completed') {
          clearInterval(pollIntervalRef.current);
          loadDashboardData(activeJobId);
        } else if (job.status === 'failed') {
          clearInterval(pollIntervalRef.current);
          setPollError(job.error_message || 'Log analysis failed');
        }
      } catch (err) {
        console.error('Job polling error:', err);
      }
    };

    fetchStatus();
    pollIntervalRef.current = setInterval(fetchStatus, 800);

    return () => clearInterval(pollIntervalRef.current);
  }, [activeJobId]);

  const loadDashboardData = async (jobId) => {
    try {
      const [sum, time, dist, top] = await Promise.all([
        api.getJobSummary(jobId),
        api.getJobTimeline(jobId),
        api.getJobDistribution(jobId),
        api.getTopAttackers(jobId, 10),
      ]);
      setSummary(sum);
      setTimelineData(time);
      setDistributionData(dist);
      setTopAttackers(top);
    } catch (err) {
      console.error('Failed to load dashboard metrics:', err);
    }
  };

  const handleJobStarted = (jobId) => {
    setPollError('');
    setActiveJobId(jobId);
    setJobStatus({ status: 'pending', progress: 0, filename: 'Processing log...' });
    setSummary(null);
    setTimelineData(null);
    setDistributionData(null);
    setTopAttackers([]);
  };

  const isProcessing = jobStatus && (jobStatus.status === 'pending' || jobStatus.status === 'processing');
  const isCompleted = jobStatus && jobStatus.status === 'completed';

  return (
    <div className="app-container">
      <Navbar backendStatus={backendConnected} />

      <main className="main-content">
        {/* Upload and Ingestion Control */}
        <UploadSection
          currentJob={jobStatus}
          onJobStarted={handleJobStarted}
          isProcessing={isProcessing}
        />

        {pollError && (
          <div className="alert alert-error">
            <AlertOctagon size={18} />
            <span>Processing failed: {pollError}</span>
          </div>
        )}

        {/* Dashboard Main Area */}
        {isCompleted && summary && (
          <>
            {/* Dashboard Action Header */}
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: '1rem',
                paddingBottom: '0.5rem',
                borderBottom: '1px solid var(--border-color)',
              }}
            >
              <div>
                <h2 style={{ fontSize: '1.25rem', fontWeight: 700, color: '#fff' }}>
                  Analysis Overview: {jobStatus?.filename}
                </h2>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                  Processed {summary.total_lines?.toLocaleString()} lines in background. Found {summary.total_suspicious?.toLocaleString()} suspicious requests across {summary.unique_ips?.toLocaleString()} unique IP addresses.
                </p>
              </div>

              <ExportButtons jobId={activeJobId} disabled={!isCompleted} />
            </div>

            {/* Summary Cards */}
            <SummaryCards summary={summary} />

            {/* Visual Charts Grid */}
            <div className="charts-grid">
              <AttackTimelineChart timelineData={timelineData} />
              <AttackDistributionChart distributionData={distributionData} />
            </div>

            {/* Top Threat Actors Table */}
            <TopAttackersTable attackers={topAttackers} />

            {/* IP Geolocation Map */}
            <GeoIPMap jobId={activeJobId} />

            {/* Recent Suspicious Events Table */}
            <RecentEventsTable jobId={activeJobId} />
          </>
        )}

        {/* Empty State / Welcome Guide when no job is selected */}
        {!jobStatus && (
          <div className="card" style={{ padding: '3rem 2rem', textAlign: 'center' }}>
            <div className="empty-state">
              <Shield className="empty-icon" />
              <h3 style={{ fontSize: '1.2rem', color: 'var(--text-primary)', fontWeight: 600 }}>
                No Security Log Loaded
              </h3>
              <p style={{ maxWidth: '600px', fontSize: '0.9rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                LogLens parses web server access logs to uncover malicious activity, including SQL Injections, Cross-Site Scripting (XSS), Directory Traversal attempts, and Brute Force authentication floods.
              </p>
              <div style={{ display: 'flex', gap: '1rem', marginTop: '0.5rem' }}>
                <div style={{ background: '#0d1527', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '1rem', textAlign: 'left', flex: 1 }}>
                  <strong style={{ color: 'var(--accent-blue)', display: 'block', marginBottom: '0.25rem' }}>
                    1. Upload Server Log
                  </strong>
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Drop an Apache or Nginx access log file up to 500 MB into the ingestion area.
                  </span>
                </div>
                <div style={{ background: '#0d1527', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '1rem', textAlign: 'left', flex: 1 }}>
                  <strong style={{ color: 'var(--accent-purple)', display: 'block', marginBottom: '0.25rem' }}>
                    2. Or Click 'Load Demo Log'
                  </strong>
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    Analyze real embedded multi-vector security attacks through the live detection engine.
                  </span>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>

      <footer className="footer">
        <div>
          LogLens v1.0.0 – Simplified Security Log Analysis &bull; Python Flask + SQLite + React.js + Recharts
        </div>
      </footer>
    </div>
  );
}
