import React from 'react';
import { useAlerts, Alert } from '../../hooks/useAlerts';
import { AlertTriangle, ShieldAlert, WifiOff, RefreshCw, Eye } from 'lucide-react';

export const AlertsFeed: React.FC = () => {
  const { alerts, loading, error, markAsRead, markAllAsRead } = useAlerts();

  const getAlertIcon = (type: string) => {
    switch (type) {
      case 'SPOOFING':
        return <ShieldAlert className="w-4 h-4 text-rose-400" />;
      case 'PORT_EXPOSED':
        return <WifiOff className="w-4 h-4 text-amber-400" />;
      case 'FRAUD':
        return <AlertTriangle className="w-4 h-4 text-purple-400" />;
      case 'OSINT_HIT':
      default:
        return <AlertTriangle className="w-4 h-4 text-sky-400" />;
    }
  };

  const timeAgo = (isoString: string) => {
    try {
      const parsed = new Date(isoString);
      const seconds = Math.floor((new Date().getTime() - parsed.getTime()) / 1000);
      
      let interval = Math.floor(seconds / 31536000);
      if (interval >= 1) return `${interval}y ago`;
      interval = Math.floor(seconds / 2592000);
      if (interval >= 1) return `${interval}mo ago`;
      interval = Math.floor(seconds / 86400);
      if (interval >= 1) return `${interval}d ago`;
      interval = Math.floor(seconds / 3600);
      if (interval >= 1) return `${interval}h ago`;
      interval = Math.floor(seconds / 60);
      if (interval >= 1) return `${interval}m ago`;
      return seconds < 10 ? 'just now' : `${Math.floor(seconds)}s ago`;
    } catch {
      return isoString;
    }
  };

  const getSeverityStyle = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical':
        return 'bg-[rgba(124,58,237,0.08)] border-l-4 border-l-[#7c3aed] border-y-slate-800 border-r-slate-800';
      case 'high':
        return 'bg-[rgba(239,68,68,0.08)] border-l-4 border-l-[#ef4444] border-y-slate-800 border-r-slate-800';
      case 'medium':
        return 'bg-[rgba(245,158,11,0.08)] border-l-4 border-l-[#f59e0b] border-y-slate-800 border-r-slate-800';
      case 'low':
      default:
        return 'bg-slate-900/40 border-l-4 border-l-[#22c55e] border-y-slate-800 border-r-slate-800';
    }
  };

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <div className="flex items-center space-x-2">
          <ShieldAlert className="w-5 h-5 text-rose-500" />
          <h2 className="text-base font-bold text-white tracking-wide">
            Threat Alert Center
          </h2>
        </div>
        {alerts.some((a) => !a.is_read) && (
          <button
            onClick={markAllAsRead}
            className="flex items-center space-x-1 text-[10px] text-indigo-400 hover:text-indigo-300 font-semibold uppercase tracking-wider transition-colors duration-300 bg-slate-800/60 hover:bg-slate-800 px-2 py-1 rounded"
          >
            <Eye className="w-3.5 h-3.5" />
            <span>Mark All Read</span>
          </button>
        )}
      </div>

      {/* Feed Container */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar">
        {loading && (
          <div className="flex flex-col items-center justify-center h-48 space-y-3">
            <RefreshCw className="w-6 h-6 text-slate-500 animate-spin" />
            <p className="text-xs font-semibold text-slate-400">Syncing active alerts feed...</p>
          </div>
        )}

        {error && (
          <div className="flex items-center justify-center h-24 p-4 text-center rounded-lg border border-red-900/30 bg-red-950/20 text-red-400">
            <span className="text-xs font-medium">Alerts connection error: {error}</span>
          </div>
        )}

        {!loading && !error && alerts.length === 0 && (
          <div className="flex flex-col items-center justify-center h-48 border border-dashed border-slate-800 rounded-lg p-6 text-center">
            <ShieldAlert className="w-8 h-8 text-emerald-500 mb-2 animate-pulse" />
            <p className="text-xs font-semibold text-slate-300">All VoIP Channels Secure</p>
            <p className="text-[10px] text-slate-500 mt-1">Real-time SIP network signatures are quiet. No violations observed.</p>
          </div>
        )}

        {!loading &&
          !error &&
          alerts.map((alert) => {
            const isUnread = !alert.is_read;
            const severityStyle = getSeverityStyle(alert.severity);
            
            return (
              <div
                key={alert.id}
                className={`relative flex items-start p-3.5 rounded-xl border transition-all duration-300 ${severityStyle} ${
                  isUnread ? 'shadow-[0_0_12px_rgba(99,102,241,0.06)]' : 'opacity-80'
                }`}
              >
                {/* Status indicator pill for unread */}
                {isUnread && (
                  <span className="absolute top-3.5 right-3.5 flex h-2 w-2">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-indigo-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-2 w-2 bg-indigo-500"></span>
                  </span>
                )}

                <div className="flex-shrink-0 p-2 bg-slate-800/80 rounded-lg border border-slate-700/50 mr-3">
                  {getAlertIcon(alert.alert_type)}
                </div>

                <div className="flex-1 min-w-0 pr-4">
                  <div className="flex items-center space-x-2">
                    <span className="text-[10px] uppercase font-bold tracking-widest text-slate-300">
                      {alert.alert_type.replace('_', ' ')}
                    </span>
                    <span className="text-[9px] font-mono text-slate-500">
                      {timeAgo(alert.created_at)}
                    </span>
                  </div>

                  <p className="text-xs text-white leading-relaxed mt-1 font-medium break-words">
                    {alert.message}
                  </p>

                  <div className="flex items-center justify-between mt-2 pt-2 border-t border-slate-800/40">
                    <span className="text-[9px] font-mono text-slate-400 truncate max-w-[180px]">
                      Session: {alert.session_id.substring(0, 8)}...
                    </span>
                    {isUnread && (
                      <button
                        onClick={() => markAsRead(alert.id)}
                        className="text-[9px] text-slate-400 hover:text-white transition-colors duration-300 font-semibold uppercase tracking-wider"
                      >
                        Dismiss
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
      </div>
    </div>
  );
};
