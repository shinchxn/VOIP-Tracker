import React, { useEffect, useState } from 'react';
import { supabase } from '../../lib/supabase';
import { Session } from '../../hooks/useSessions';
import { Shield, Eye, ShieldAlert, Cpu, Check, AlertTriangle } from 'lucide-react';
import { RiskBadge } from '../shared/RiskBadge';

interface PortTableProps {
  session: Session | null;
}

interface PortScanRecord {
  id: string;
  ip: string;
  session_id: string;
  open_ports: Array<{
    port: number;
    service: string;
    risk: string;
  }> | null;
  risk_ports: string[] | null;
  admin_exposed: boolean;
  sip_unencrypted: boolean;
  stun_exposed: boolean;
  total_open_ports: number;
  risk_level: string;
  scanned_at: string;
}

export const PortTable: React.FC<PortTableProps> = ({ session }) => {
  const [scan, setScan] = useState<PortScanRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!session) {
      setScan(null);
      return;
    }

    let active = true;
    setLoading(true);
    setError(null);

    async function fetchPortScan() {
      try {
        const { data, error: fetchError } = await supabase
          .from('port_scan_results')
          .select('*')
          .eq('session_id', session.id)
          .maybeSingle();

        if (fetchError) throw fetchError;
        if (active) {
          setScan(data as PortScanRecord | null);
        }
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to fetch port scan');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchPortScan();

    return () => {
      active = false;
    };
  }, [session]);

  const getPortRiskColor = (risk: string) => {
    switch (risk.toUpperCase()) {
      case 'CRITICAL':
        return 'text-[#7c3aed] font-semibold';
      case 'HIGH':
        return 'text-[#ef4444] font-semibold';
      case 'MEDIUM':
        return 'text-[#f59e0b] font-semibold';
      case 'LOW':
      default:
        return 'text-[#22c55e] font-semibold';
    }
  };

  const openPortsList = scan?.open_ports || [];

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center space-x-2 px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <Cpu className="w-5 h-5 text-indigo-400" />
        <h2 className="text-base font-bold text-white tracking-wide">
          Port Exposure Mapping
        </h2>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4 custom-scrollbar">
        {!session ? (
          <div className="flex flex-col items-center justify-center h-48 text-center border border-dashed border-slate-800 rounded-lg p-6">
            <ShieldAlert className="w-8 h-8 text-slate-600 mb-2" />
            <p className="text-xs font-semibold text-slate-400">Select Intercept Session</p>
            <p className="text-[10px] text-slate-500 mt-1">Shodan port scan metrics populate automatically per active session.</p>
          </div>
        ) : (
          <>
            {loading && (
              <div className="flex flex-col items-center justify-center h-48 space-y-3">
                <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
                <p className="text-xs text-slate-400">Querying active firewall configurations...</p>
              </div>
            )}

            {error && (
              <div className="p-3 text-xs text-red-400 border border-red-900/30 bg-red-950/20 rounded-lg">
                Query error: {error}
              </div>
            )}

            {!loading && !error && (
              <div className="space-y-4">
                {/* Exposure Pills */}
                <div className="flex flex-wrap gap-2">
                  <div
                    className={`inline-flex items-center px-2.5 py-1 rounded-lg border text-xs font-semibold ${
                      scan?.admin_exposed
                        ? 'bg-red-950/40 border-red-500/25 text-red-400'
                        : 'bg-slate-900/50 border-slate-800 text-slate-400'
                    }`}
                  >
                    <AlertTriangle className="w-3.5 h-3.5 mr-1.5" />
                    Admin Panel: {scan?.admin_exposed ? 'EXPOSED' : 'SECURE'}
                  </div>

                  <div
                    className={`inline-flex items-center px-2.5 py-1 rounded-lg border text-xs font-semibold ${
                      scan?.sip_unencrypted
                        ? 'bg-amber-950/40 border-amber-500/25 text-amber-400'
                        : 'bg-slate-900/50 border-slate-800 text-slate-400'
                    }`}
                  >
                    <ShieldAlert className="w-3.5 h-3.5 mr-1.5" />
                    SIP 5060: {scan?.sip_unencrypted ? 'UNENCRYPTED' : 'TLS'}
                  </div>

                  <div
                    className={`inline-flex items-center px-2.5 py-1 rounded-lg border text-xs font-semibold ${
                      scan?.stun_exposed
                        ? 'bg-sky-950/40 border-sky-500/25 text-sky-400'
                        : 'bg-slate-900/50 border-slate-800 text-slate-400'
                    }`}
                  >
                    <Eye className="w-3.5 h-3.5 mr-1.5" />
                    STUN Service: {scan?.stun_exposed ? 'ACTIVE' : 'INACTIVE'}
                  </div>
                </div>

                {/* Ports Table */}
                <div className="border border-slate-800/80 rounded-xl overflow-hidden bg-slate-950/20">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="bg-slate-900/50 text-[10px] uppercase font-bold tracking-widest text-slate-500 border-b border-slate-800/85">
                        <th className="px-4 py-3">Port</th>
                        <th className="px-4 py-3">Service Name</th>
                        <th className="px-4 py-3">Risk Assessment</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/50">
                      {openPortsList.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-4 py-8 text-center text-xs text-slate-500 font-semibold uppercase tracking-wider">
                            No open ports detected via passive scan
                          </td>
                        </tr>
                      ) : (
                        openPortsList.map((row, index) => (
                          <tr key={index} className="hover:bg-slate-900/20 transition-colors duration-200">
                            <td className="px-4 py-3 text-xs font-mono font-extrabold text-indigo-400">
                              {row.port}
                            </td>
                            <td className="px-4 py-3 text-xs text-white font-medium">
                              {row.service}
                            </td>
                            <td className={`px-4 py-3 text-xs uppercase tracking-wider ${getPortRiskColor(row.risk)}`}>
                              {row.risk}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>

                {scan && (
                  <div className="flex items-center justify-between pt-2 text-[10px] text-slate-500 border-t border-slate-800/40 font-semibold uppercase tracking-wider">
                    <span>Total Open Ports: <b className="text-white font-mono">{scan.total_open_ports}</b></span>
                    <span>Max Firewall Risk: <b className="text-white font-mono">{scan.risk_level}</b></span>
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
