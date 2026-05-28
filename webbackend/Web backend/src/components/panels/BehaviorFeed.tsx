import React, { useEffect, useState } from 'react';
import { supabase } from '../../lib/supabase';
import { Session } from '../../hooks/useSessions';
import { RiskBadge } from '../shared/RiskBadge';
import { AlertCircle, ShieldAlert, Cpu } from 'lucide-react';

interface BehaviorFeedProps {
  session: Session | null;
}

export interface BehavioralFlag {
  id: string;
  session_id: string;
  flag_type: string;
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  detected_at: string;
}

const severityOrder: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const BehaviorFeed: React.FC<BehaviorFeedProps> = ({ session }) => {
  const [flags, setFlags] = useState<BehavioralFlag[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!session) {
      setFlags([]);
      return;
    }

    let active = true;
    setLoading(true);
    setError(null);

    async function fetchFlags() {
      try {
        const { data, error: fetchError } = await supabase
          .from('behavioral_flags')
          .select('*')
          .eq('session_id', session.id);

        if (fetchError) throw fetchError;
        if (active) {
          const sorted = ((data as BehavioralFlag[]) || []).sort(
            (a, b) => (severityOrder[b.severity] || 0) - (severityOrder[a.severity] || 0)
          );
          setFlags(sorted);
        }
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to fetch behavioral flags');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchFlags();

    const channel = supabase
      .channel(`flags-${session.id}`)
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: 'behavioral_flags',
          filter: `session_id=eq.${session.id}`,
        },
        (payload) => {
          if (payload.eventType === 'INSERT') {
            const newFlag = payload.new as BehavioralFlag;
            setFlags((prev) => {
              if (prev.some((f) => f.id === newFlag.id)) return prev;
              const combined = [newFlag, ...prev];
              return combined.sort(
                (a, b) => (severityOrder[b.severity] || 0) - (severityOrder[a.severity] || 0)
              );
            });
          } else if (payload.eventType === 'UPDATE') {
            const updatedFlag = payload.new as BehavioralFlag;
            setFlags((prev) => {
              const updatedList = prev.map((f) => (f.id === updatedFlag.id ? updatedFlag : f));
              return updatedList.sort(
                (a, b) => (severityOrder[b.severity] || 0) - (severityOrder[a.severity] || 0)
              );
            });
          } else if (payload.eventType === 'DELETE') {
            const deletedId = (payload.old as { id: string }).id;
            setFlags((prev) => prev.filter((f) => f.id !== deletedId));
          }
        }
      )
      .subscribe();

    return () => {
      active = false;
      supabase.removeChannel(channel);
    };
  }, [session]);

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center space-x-2 px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <AlertCircle className="w-5 h-5 text-indigo-400" />
        <h2 className="text-base font-bold text-white tracking-wide">
          Behavioral Logs & Flags
        </h2>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar">
        {!session ? (
          <div className="flex flex-col items-center justify-center h-48 text-center border border-dashed border-slate-800 rounded-lg p-6">
            <ShieldAlert className="w-8 h-8 text-slate-600 mb-2" />
            <p className="text-xs font-semibold text-slate-400">Select Intercept Session</p>
            <p className="text-[10px] text-slate-500 mt-1">Live fraud signals and behavioral triggers stream here when verified.</p>
          </div>
        ) : (
          <>
            {loading && (
              <div className="flex flex-col items-center justify-center h-48 space-y-3">
                <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
                <p className="text-xs text-slate-400">Extracting forensic telemetry logs...</p>
              </div>
            )}

            {error && (
              <div className="p-3 text-xs text-red-400 border border-red-900/30 bg-red-950/20 rounded-lg">
                Query error: {error}
              </div>
            )}

            {!loading && !error && flags.length === 0 && (
              <div className="flex flex-col items-center justify-center h-48 border border-dashed border-slate-850 rounded-lg p-6 text-center">
                <Cpu className="w-8 h-8 text-emerald-500 mb-2 opacity-80" />
                <p className="text-xs font-semibold text-slate-300">Clean Telemetry Signatures</p>
                <p className="text-[10px] text-slate-500 mt-1">This VoIP channel is exhibiting normal, non-evasive routing metrics.</p>
              </div>
            )}

            {!loading &&
              !error &&
              flags.map((flag) => {
                let borderStyle = 'border-slate-800';
                switch (flag.severity.toLowerCase()) {
                  case 'critical':
                    borderStyle = 'border-l-4 border-l-[#7c3aed] border-y-slate-800 border-r-slate-800 bg-[rgba(124,58,237,0.03)]';
                    break;
                  case 'high':
                    borderStyle = 'border-l-4 border-l-[#ef4444] border-y-slate-800 border-r-slate-800 bg-[rgba(239,68,68,0.03)]';
                    break;
                  case 'medium':
                    borderStyle = 'border-l-4 border-l-[#f59e0b] border-y-slate-800 border-r-slate-800 bg-[rgba(245,158,11,0.03)]';
                    break;
                  case 'low':
                  default:
                    borderStyle = 'border-l-4 border-l-[#22c55e] border-y-slate-800 border-r-slate-800 bg-[rgba(34,197,94,0.03)]';
                    break;
                }

                return (
                  <div
                    key={flag.id}
                    className={`flex flex-col p-4 rounded-xl border transition-all duration-300 hover:border-slate-700/80 ${borderStyle}`}
                  >
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-mono text-xs font-bold text-white tracking-wide uppercase">
                        {flag.flag_type.replace(/_/g, ' ')}
                      </span>
                      <div className="flex items-center space-x-2">
                        <RiskBadge level={flag.severity} />
                        <span className="text-[10px] bg-slate-800/80 text-slate-300 font-extrabold px-2 py-0.5 rounded border border-slate-700/60 font-mono">
                          +{flag.weight}
                        </span>
                      </div>
                    </div>
                    <p className="text-xs text-slate-350 leading-relaxed font-medium">
                      {flag.description}
                    </p>
                  </div>
                );
              })}
          </>
        )}
      </div>
    </div>
  );
};
