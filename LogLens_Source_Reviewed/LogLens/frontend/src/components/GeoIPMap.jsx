import React, { useEffect, useState } from 'react';
import { MapContainer, TileLayer, Marker, Popup } from 'react-leaflet';
import L from 'leaflet';
import { Globe, Info, ShieldAlert, AlertCircle, MapPin } from 'lucide-react';
import { api } from '../services/api';

// Custom pulsing map marker icon using Leaflet divIcon
const createCustomIcon = (severity) => {
  const color =
    severity === 'Critical'
      ? '#ef4444'
      : severity === 'High'
      ? '#f97316'
      : severity === 'Medium'
      ? '#f59e0b'
      : '#38bdf8';

  return L.divIcon({
    className: 'custom-map-pin',
    html: `
      <div style="
        width: 14px;
        height: 14px;
        background-color: ${color};
        border: 2px solid #ffffff;
        border-radius: 50%;
        box-shadow: 0 0 8px ${color};
        transform: translate(-50%, -50%);
      "></div>
    `,
    iconSize: [14, 14],
    iconAnchor: [7, 7],
  });
};

const getIpBadgeClass = (ipType) => {
  if (ipType.includes('Documentation')) return 'badge-low';
  if (ipType.includes('Private')) return 'badge-success';
  if (ipType.includes('Loopback')) return 'badge-medium';
  if (ipType.includes('Public')) return 'badge-high';
  return 'badge-low';
};

export default function GeoIPMap({ jobId }) {
  const [geoData, setGeoData] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!jobId) return;
    setLoading(true);
    api
      .getGeoIP(jobId)
      .then((data) => setGeoData(data))
      .catch((err) => console.error('Failed to load GeoIP:', err))
      .finally(() => setLoading(false));
  }, [jobId]);

  if (!geoData) return null;

  const locations = geoData.locations || [];
  const publicWithCoords = locations.filter(
    (loc) => loc.latitude !== null && loc.longitude !== null
  );

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title">
            <Globe size={18} color="var(--accent-blue)" /> IP Geolocation Intelligence
          </h3>
          <p className="card-subtitle">
            Geographic distribution of suspicious threat IP addresses.
          </p>
        </div>

        <div>
          {geoData.geoip_database_available ? (
            <span className="badge badge-success">MaxMind GeoLite2 Active</span>
          ) : (
            <span className="badge badge-medium">GeoLite2 Fallback Mode</span>
          )}
        </div>
      </div>

      {/* Educational Disclaimer Banner */}
      <div className="disclaimer-banner">
        <Info size={16} style={{ flexShrink: 0, color: 'var(--accent-blue)' }} />
        <span>
          <strong>SysAdmin Note:</strong> {geoData.disclaimer}
        </span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1.2fr', gap: '1.25rem', marginTop: '1.25rem' }}>
        {/* Interactive Map with OpenStreetMap */}
        <div className="map-container" style={{ position: 'relative' }}>
          <MapContainer
            center={[20, 0]}
            zoom={2}
            scrollWheelZoom={false}
            style={{ height: '100%', width: '100%', background: '#0a0f1d' }}
          >
            {/* OpenStreetMap tile layer (100% free, no API key required, no watermarks) */}
            <TileLayer
              attribution='&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors'
              url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
              className="map-dark-tiles"
            />

            {publicWithCoords.map((loc, idx) => (
              <Marker
                key={idx}
                position={[loc.latitude, loc.longitude]}
                icon={createCustomIcon(loc.max_severity)}
              >
                <Popup>
                  <div style={{ color: '#0f172a', fontSize: '0.8rem', minWidth: '160px' }}>
                    <div style={{ fontWeight: 700, fontSize: '0.9rem', marginBottom: '0.2rem' }}>
                      {loc.ip}
                    </div>
                    <div>
                      <strong>Location:</strong> {loc.city}, {loc.country_name}
                    </div>
                    <div>
                      <strong>Events Flagged:</strong> {loc.event_count}
                    </div>
                    <div>
                      <strong>Attack Types:</strong> {loc.categories.join(', ')}
                    </div>
                    <div>
                      <strong>Max Severity:</strong> {loc.max_severity}
                    </div>
                    <div style={{ marginTop: '0.3rem', fontSize: '0.7rem', color: '#64748b' }}>
                      Classification: {loc.ip_type}
                    </div>
                  </div>
                </Popup>
              </Marker>
            ))}
          </MapContainer>

          {publicWithCoords.length === 0 && (
            <div
              style={{
                position: 'absolute',
                bottom: '12px',
                left: '12px',
                right: '12px',
                background: 'rgba(15, 23, 42, 0.92)',
                border: '1px solid #334155',
                borderRadius: '8px',
                padding: '0.75rem 1rem',
                zIndex: 1000,
                fontSize: '0.8rem',
                color: '#cbd5e1',
                display: 'flex',
                alignItems: 'center',
                gap: '0.6rem',
                boxShadow: '0 4px 12px rgba(0, 0, 0, 0.5)',
              }}
            >
              <MapPin size={18} color="var(--accent-blue)" style={{ flexShrink: 0 }} />
              <div>
                <strong>No Public GPS Coordinates Plotted:</strong> Detected addresses in this sample are RFC 1918 Private or RFC 5737 Documentation ranges without public internet geolocation. Download <code className="mono">GeoLite2-City.mmdb</code> to resolve live public IP coordinates.
              </div>
            </div>
          )}
        </div>

        {/* IP Classification Breakdown List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', maxHeight: '380px', overflowY: 'auto' }}>
          <h4 style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase' }}>
            IP Classification & Origin ({locations.length} addresses)
          </h4>

          {locations.map((loc, idx) => (
            <div
              key={idx}
              style={{
                background: '#0d1527',
                border: '1px solid var(--border-color)',
                borderRadius: '6px',
                padding: '0.65rem 0.85rem',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                fontSize: '0.8rem',
              }}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <span className="mono" style={{ fontWeight: 600, color: 'var(--accent-blue)' }}>
                    {loc.ip}
                  </span>
                  <span className={`badge ${getIpBadgeClass(loc.ip_type)}`} style={{ fontSize: '0.65rem', padding: '0.1rem 0.4rem' }}>
                    {loc.ip_type}
                  </span>
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  {loc.is_public ? `${loc.city || 'Unknown'}, ${loc.country_name || 'Public'}` : loc.country_name}
                </div>
              </div>

              <div style={{ textAlign: 'right', flexShrink: 0 }}>
                <span style={{ fontWeight: 700, color: '#f1f5f9' }}>
                  {loc.event_count} request(s)
                </span>
                <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                  Severity: {loc.max_severity}
                </div>
              </div>
            </div>
          ))}

          {locations.length === 0 && (
            <div className="empty-state" style={{ padding: '2rem 1rem' }}>
              <p>No IP records available.</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
