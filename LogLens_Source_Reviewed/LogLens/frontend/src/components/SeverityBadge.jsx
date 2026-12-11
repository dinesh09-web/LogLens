import React from 'react';
import { AlertCircle, AlertTriangle, Info, ShieldAlert } from 'lucide-react';

export default function SeverityBadge({ severity }) {
  switch (severity?.toLowerCase()) {
    case 'critical':
      return (
        <span className="badge badge-critical">
          <ShieldAlert size={12} /> Critical
        </span>
      );
    case 'high':
      return (
        <span className="badge badge-high">
          <AlertCircle size={12} /> High
        </span>
      );
    case 'medium':
      return (
        <span className="badge badge-medium">
          <AlertTriangle size={12} /> Medium
        </span>
      );
    case 'low':
      return (
        <span className="badge badge-low">
          <Info size={12} /> Low
        </span>
      );
    default:
      return <span className="badge badge-low">{severity || 'Info'}</span>;
  }
}
