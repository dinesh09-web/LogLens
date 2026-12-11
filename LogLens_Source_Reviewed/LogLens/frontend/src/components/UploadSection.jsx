import React, { useState, useRef } from 'react';
import { UploadCloud, Play, FileText, CheckCircle2, AlertOctagon, Loader2 } from 'lucide-react';
import { api } from '../services/api';

export default function UploadSection({ currentJob, onJobStarted, isProcessing }) {
  const [dragActive, setDragActive] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(null);
  const fileInputRef = useRef(null);

  const formatBytes = (bytes) => {
    if (!bytes) return '0 B';
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / 1024).toFixed(0)} KB`;
  };

  const handleFile = async (file) => {
    if (!file) return;

    // Validate extension
    const ext = file.name.split('.').pop().toLowerCase();
    if (ext !== 'log' && ext !== 'txt') {
      setErrorMessage('Invalid file format. Please upload a standard web server .log or .txt file.');
      return;
    }

    // Validate size (500 MB)
    if (file.size > 500 * 1024 * 1024) {
      setErrorMessage('File size exceeds the 500 MB limit.');
      return;
    }

    if (file.size === 0) {
      setErrorMessage('The selected file is empty (0 bytes).');
      return;
    }

    setErrorMessage('');
    setUploading(true);
    setUploadProgress({ percent: 0, bytesSent: 0, totalBytes: file.size, fileName: file.name });
    try {
      const res = await api.uploadLog(file, (progress) => {
        setUploadProgress({ ...progress, fileName: file.name });
      });
      onJobStarted(res.job_id);
    } catch (err) {
      setErrorMessage(err.message || 'File upload failed');
    } finally {
      setUploading(false);
      setUploadProgress(null);
    }
  };

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFile(e.dataTransfer.files[0]);
    }
  };

  const handleDemoClick = async () => {
    setErrorMessage('');
    setUploading(true);
    try {
      const res = await api.loadDemoLog();
      onJobStarted(res.job_id);
    } catch (err) {
      setErrorMessage(err.message || 'Failed to initialize demo log');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">
            <UploadCloud size={20} color="var(--accent-blue)" /> Log File Ingestion Engine
          </h2>
          <p className="card-subtitle">
            Upload Apache or Nginx access logs (up to 500 MB) or test instantly with realistic demo logs.
          </p>
        </div>
      </div>

      {errorMessage && (
        <div className="alert alert-error" style={{ marginBottom: '1.25rem' }}>
          <AlertOctagon size={18} />
          <span>{errorMessage}</span>
        </div>
      )}

      <div className="upload-container">
        {/* Dropzone */}
        <div
          className={`dropzone ${dragActive ? 'drag-active' : ''}`}
          onDragEnter={handleDrag}
          onDragLeave={handleDrag}
          onDragOver={handleDrag}
          onDrop={handleDrop}
          onClick={() => !isProcessing && !uploading && fileInputRef.current?.click()}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt"
            style={{ display: 'none' }}
            onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
            disabled={isProcessing || uploading}
          />

          <UploadCloud className="dropzone-icon" />
          <div className="dropzone-text">
            {uploading ? 'Uploading log file to server...' : 'Drag and drop your web server .log file here'}
          </div>
          <div className="dropzone-hint">
            Supports Apache Combined, CLF, and Nginx formats (Streaming parser handles up to 500 MB)
          </div>

          <button
            type="button"
            className="btn btn-secondary"
            style={{ marginTop: '0.5rem' }}
            disabled={isProcessing || uploading}
          >
            <FileText size={16} /> Browse Log File
          </button>
        </div>

        {/* Demo & Status Panel */}
        <div className="control-panel">
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-primary)' }}>
              Quick Evaluation
            </h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Don't have a log file handy? Execute our realistic security demo log containing normal traffic, SQLi, XSS, Directory Traversal, and Brute Force attacks.
            </p>
            <button
              type="button"
              className="btn btn-demo"
              onClick={handleDemoClick}
              disabled={isProcessing || uploading}
            >
              {uploading ? (
                <Loader2 size={16} className="spin" />
              ) : (
                <Play size={16} />
              )}
              Load Demo Log
            </button>
          </div>

          {/* Active Upload Progress */}
          {uploading && uploadProgress && (
            <div className="progress-container">
              <div className="progress-header">
                <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <Loader2 size={14} className="spin" />
                  <strong>{uploadProgress.fileName}</strong> (UPLOADING
                  {uploadProgress.totalChunks
                    ? ` CHUNK ${uploadProgress.chunkIndex || 0}/${uploadProgress.totalChunks}`
                    : ''}
                  )
                </span>
                <span>{uploadProgress.percent}%</span>
              </div>
              <div className="progress-bar-bg">
                <div
                  className="progress-bar-fill"
                  style={{ width: `${uploadProgress.percent}%` }}
                />
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between' }}>
                <span>Uploaded: {formatBytes(uploadProgress.bytesSent)}</span>
                <span>Total: {formatBytes(uploadProgress.totalBytes)}</span>
              </div>
            </div>
          )}

          {/* Active Job Progress */}
          {currentJob && !uploading && (
            <div className="progress-container">
              <div className="progress-header">
                <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  {currentJob.status === 'processing' && <Loader2 size={14} className="spin" />}
                  {currentJob.status === 'completed' && <CheckCircle2 size={14} color="var(--accent-green)" />}
                  {currentJob.status === 'failed' && <AlertOctagon size={14} color="var(--accent-red)" />}
                  <strong>{currentJob.filename}</strong> ({currentJob.status.toUpperCase()})
                </span>
                <span>{currentJob.progress}%</span>
              </div>

              <div className="progress-bar-bg">
                <div
                  className="progress-bar-fill"
                  style={{
                    width: `${currentJob.progress}%`,
                    background:
                      currentJob.status === 'failed'
                        ? 'var(--accent-red)'
                        : currentJob.status === 'completed'
                        ? 'linear-gradient(90deg, #10b981 0%, #059669 100%)'
                        : undefined,
                  }}
                />
              </div>

              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between' }}>
                <span>Lines: {currentJob.total_lines?.toLocaleString() || 0}</span>
                <span>Threats: {currentJob.suspicious_count?.toLocaleString() || 0}</span>
                <span>Invalid: {currentJob.invalid_lines?.toLocaleString() || 0}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
