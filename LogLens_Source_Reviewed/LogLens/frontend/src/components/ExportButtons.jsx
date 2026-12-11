import React from 'react';
import { Download, FileSpreadsheet, FileCode } from 'lucide-react';
import { api } from '../services/api';

export default function ExportButtons({ jobId, disabled }) {
  const handleExportCsv = () => {
    if (!jobId) return;
    window.location.href = api.getExportCsvUrl(jobId);
  };

  const handleExportJson = () => {
    if (!jobId) return;
    window.location.href = api.getExportJsonUrl(jobId);
  };

  return (
    <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
      <button
        type="button"
        className="btn btn-secondary"
        onClick={handleExportCsv}
        disabled={disabled}
        title="Export detected suspicious events to CSV (RFC 4180)"
      >
        <FileSpreadsheet size={16} color="var(--accent-green)" />
        Export CSV
      </button>

      <button
        type="button"
        className="btn btn-secondary"
        onClick={handleExportJson}
        disabled={disabled}
        title="Export detected suspicious events to structured JSON"
      >
        <FileCode size={16} color="var(--accent-blue)" />
        Export JSON
      </button>
    </div>
  );
}
