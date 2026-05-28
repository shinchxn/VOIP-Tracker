import React from 'react';
import { useSessions, Session } from '../../hooks/useSessions';
import { RiskBadge } from '../shared/RiskBadge';
import { Shield, Users, Network, Clock } from 'lucide-react';

interface SessionsPanelProps {
  onSessionSelect: (session: Session) => void;
  selectedSessionId?: string;
}

export const SessionsPanel: React.FC<SessionsPanelProps> = ({
  onSessionSelect,
  selectedSessionId,
}) => {
  const { sessions, loading, error } = useSessions();

  const formatLocalTime = (isoString: string) => {
    try {
      const date = new Date(isoString);
      return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return isoString;
    }
  };

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <div className="flex items-center space-x-2">
          <Network className="w-5 h-5 text-indigo-400" />
          <h2 className="text-base font-bold text-white tracking-wide">
            Live Intercept Feed
          </h2>
        </div>
        <span className="text-xs bg-indigo-950 text-indigo-300 font-semibold px-2 py-0.5 rounded-full border border-indigo-800/30">
          {sessions.length} active
        </span>
      </div>

      {/* Sessions Content */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar">
        {loading && (
          <div className="flex flex-col items-center justify-center h-48 space-y-3">
            <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
            <p className="text-xs font-semibold text-slate-400">Intercepting active VoIP channels...</p>
          </div>
        )}

        {error && (
          <div className="flex items-center justify-center h-32 p-4 text-center rounded-lg border border-red-900/30 bg-red-950/20 text-red-400">
            <span className="text-xs font-medium">Error linking feed: {error}</span>
          </div>
        )}

        {!loading && !error && sessions.length === 0 && (
          <div className="flex flex-col items-center justify-center h-48 border border-dashed border-slate-800 rounded-lg p-6 text-center">
            <Users className="w-8 h-8 text-slate-500 mb-2" />
            <p className="text-xs font-semibold text-slate-400">No VoIP Intercepts Detected</p>
            <p className="text-[10px] text-slate-500 mt-1">Upload a PCAP capture or await Android VPN packet streaming.</p>
          </div>
        )}

        {!loading &&
          !error &&
          sessions.map((session) => {
            const isSelected = session.id === selectedSessionId;
            return (
              <div
                key={session.id}
                onClick={() => onSessionSelect(session)}
                className={`relative group flex flex-col p-4 rounded-xl border transition-all duration-300 cursor-pointer ${
                  isSelected
                    ? 'bg-slate-800/70 border-indigo-500/80 shadow-[0_0_15px_rgba(99,102,241,0.15)]'
                    : 'bg-slate-900/50 border-slate-800/60 hover:bg-slate-800/40 hover:border-slate-700/80'
                }`}
              >
                {/* Visual Highlight indicator */}
                {isSelected && (
                  <div className="absolute left-0 top-3 bottom-3 w-1 bg-indigo-500 rounded-r" />
                )}

                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center space-x-1.5 min-w-0">
                    <span className="text-[10px] font-mono bg-slate-800 px-2 py-0.5 text-slate-300 rounded font-semibold tracking-wider max-w-[120px] truncate">
                      {session.call_id ? session.call_id : `ID: ${session.id.substring(0, 8)}`}
                    </span>
                    <span className="text-[10px] bg-slate-850 px-1.5 py-0.5 text-slate-400 rounded-md font-bold uppercase tracking-wider">
                      {session.protocol || 'SIP'}
                    </span>
                  </div>
                  <RiskBadge level={session.risk_level} />
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs text-slate-400 mt-1">
                  <div className="flex flex-col">
                    <span className="text-[9px] uppercase tracking-widest text-slate-500 font-bold">Source Endpoint</span>
                    <span className="font-mono text-white mt-0.5 font-medium truncate">
                      {session.src_ip || '0.0.0.0'}:{session.src_port || '—'}
                    </span>
                  </div>
                  <div className="flex flex-col">
                    <span className="text-[9px] uppercase tracking-widest text-slate-500 font-bold">Destination IP</span>
                    <span className="font-mono text-white mt-0.5 font-medium truncate">
                      {session.dst_ip || '0.0.0.0'}:{session.dst_port || '—'}
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between mt-3 pt-2.5 border-t border-slate-800/50 text-[10px] text-slate-400">
                  <div className="flex items-center space-x-1">
                    <Shield className="w-3.5 h-3.5 text-indigo-400" />
                    <span className="font-semibold text-slate-300">
                      {session.provider ? `${session.provider} (${session.provider_confidence}%)` : 'Fingerprinting Provider...'}
                    </span>
                  </div>
                  <div className="flex items-center space-x-1 text-slate-500">
                    <Clock className="w-3 h-3" />
                    <span>{formatLocalTime(session.created_at)}</span>
                  </div>
                </div>
              </div>
            );
          })}
      </div>
    </div>
  );
};
