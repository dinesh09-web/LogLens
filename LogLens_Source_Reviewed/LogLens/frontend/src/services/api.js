const BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api';
const CHUNKED_UPLOAD_THRESHOLD = 5 * 1024 * 1024; // Use chunked upload for files > 5 MB

export const api = {
  async checkHealth() {
    const res = await fetch(`${BASE_URL}/health`);
    if (!res.ok) throw new Error('Health check failed');
    return res.json();
  },

  async uploadLog(file, onProgress) {
    if (file.size > CHUNKED_UPLOAD_THRESHOLD) {
      return this.uploadLogChunked(file, onProgress);
    }

    return new Promise((resolve, reject) => {
      const formData = new FormData();
      formData.append('file', file);

      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${BASE_URL}/upload`);

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && onProgress) {
          const percent = Math.min(100, Math.round((event.loaded / event.total) * 100));
          onProgress({
            percent,
            bytesSent: event.loaded,
            totalBytes: event.total,
            mode: 'direct',
          });
        }
      };

      xhr.onload = () => {
        let data = {};
        try {
          data = JSON.parse(xhr.responseText || '{}');
        } catch {
          data = {};
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          reject(new Error(data.message || data.error || 'Upload failed'));
        }
      };

      xhr.onerror = () => reject(new Error('Network error during file upload'));
      xhr.send(formData);
    });
  },

  async uploadLogChunked(file, onProgress) {
    const initRes = await fetch(`${BASE_URL}/upload/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: file.name, file_size: file.size }),
    });
    const initData = await initRes.json();
    if (!initRes.ok) {
      throw new Error(initData.message || initData.error || 'Failed to initialize chunked upload');
    }

    const { upload_id: uploadId, chunk_size: chunkSize } = initData;
    const totalChunks = Math.ceil(file.size / chunkSize);
    let bytesSent = 0;

    try {
      for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
        const start = chunkIndex * chunkSize;
        const end = Math.min(file.size, start + chunkSize);
        const blob = file.slice(start, end);

        const formData = new FormData();
        formData.append('upload_id', uploadId);
        formData.append('chunk_index', String(chunkIndex));
        formData.append('chunk', blob, file.name);

        const chunkRes = await fetch(`${BASE_URL}/upload/chunk`, {
          method: 'POST',
          body: formData,
        });
        const chunkData = await chunkRes.json();
        if (!chunkRes.ok) {
          throw new Error(chunkData.message || chunkData.error || `Chunk ${chunkIndex + 1} upload failed`);
        }

        bytesSent = end;
        if (onProgress) {
          onProgress({
            percent: Math.min(100, Math.round((bytesSent / file.size) * 100)),
            bytesSent,
            totalBytes: file.size,
            chunkIndex: chunkIndex + 1,
            totalChunks,
            mode: 'chunked',
          });
        }
      }

      const completeRes = await fetch(`${BASE_URL}/upload/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ upload_id: uploadId }),
      });
      const completeData = await completeRes.json();
      if (!completeRes.ok) {
        throw new Error(completeData.message || completeData.error || 'Failed to finalize upload');
      }
      return completeData;
    } catch (err) {
      // Best-effort cleanup of partial server upload on failure
      fetch(`${BASE_URL}/upload/${uploadId}`, { method: 'DELETE' }).catch(() => {});
      throw err;
    }
  },

  async loadDemoLog() {
    const res = await fetch(`${BASE_URL}/demo`, {
      method: 'POST',
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.message || data.error || 'Failed to load demo log');
    }
    return data;
  },

  async getJobStatus(jobId) {
    const res = await fetch(`${BASE_URL}/jobs/${jobId}`);
    if (!res.ok) throw new Error('Failed to retrieve job status');
    return res.json();
  },

  async getJobSummary(jobId) {
    const res = await fetch(`${BASE_URL}/jobs/${jobId}/summary`);
    if (!res.ok) throw new Error('Failed to retrieve dashboard summary');
    return res.json();
  },

  async getJobTimeline(jobId) {
    const res = await fetch(`${BASE_URL}/jobs/${jobId}/timeline`);
    if (!res.ok) throw new Error('Failed to retrieve attack timeline');
    return res.json();
  },

  async getJobDistribution(jobId) {
    const res = await fetch(`${BASE_URL}/jobs/${jobId}/distribution`);
    if (!res.ok) throw new Error('Failed to retrieve attack distribution');
    return res.json();
  },

  async getTopAttackers(jobId, limit = 10) {
    const res = await fetch(`${BASE_URL}/jobs/${jobId}/top-attackers?limit=${limit}`);
    if (!res.ok) throw new Error('Failed to retrieve top attackers');
    return res.json();
  },

  async getRecentEvents(jobId, { limit = 25, offset = 0, category = '', severity = '', search = '' } = {}) {
    const params = new URLSearchParams({ limit, offset });
    if (category) params.append('category', category);
    if (severity) params.append('severity', severity);
    if (search) params.append('search', search);

    const res = await fetch(`${BASE_URL}/jobs/${jobId}/recent-events?${params.toString()}`);
    if (!res.ok) throw new Error('Failed to retrieve recent events');
    return res.json();
  },

  async getGeoIP(jobId) {
    const res = await fetch(`${BASE_URL}/jobs/${jobId}/geoip`);
    if (!res.ok) throw new Error('Failed to retrieve GeoIP data');
    return res.json();
  },

  getExportCsvUrl(jobId) {
    return `${BASE_URL}/jobs/${jobId}/export/csv`;
  },

  getExportJsonUrl(jobId) {
    return `${BASE_URL}/jobs/${jobId}/export/json`;
  },
};
