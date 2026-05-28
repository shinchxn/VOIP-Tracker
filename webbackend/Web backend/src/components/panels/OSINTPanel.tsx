import React, { useEffect, useState } from 'react';
import { supabase } from '../../lib/supabase';
import { Session } from '../../hooks/useSessions';
import {
  Globe,
  MapPin,
  Building2,
  ShieldAlert,
  Cpu,
  Search,
  CheckCircle2,
  AlertOctagon,
  Shield,
  Database,
  Radar,
  Network,
  AlertTriangle,
  Tag,
} from 'lucide-react';

interface OSINTPanelProps {
  session: Session | null;
}

interface OSINTData {
  abuseipdb_score: number;
  abuseipdb_reports: number;
  google_pse_hits: any;
  
  // CrowdSec
  crowdsec_classification: 'malicious' | 'benign' | null;
  crowdsec_data: any[] | null;
  
  // SpiderFoot
  spiderfoot_classification: 'malicious' | 'benign' | 'unknown' | null;
  spiderfoot_scan_id: string | null;
  spiderfoot_data: any[] | null;
  
  // MISP
  misp_classification: 'malicious' | 'benign' | null;
  misp_data: any[] | null;
  
  // Combined Classification
  combined_classification: 'malicious' | 'benign' | 'unknown' | null;

  // Self-hosted ports
  self_hosted_open_ports: number[] | null;
  self_hosted_services: string[] | null;
  self_hosted_risk_ports: number[] | null;
}

interface InfraData {
  asn: string | null;
  asn_org: string | null;
  hosting_provider: string | null;
  country: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  is_vps: boolean;
  is_datacenter: boolean;
  is_tor: boolean;
  is_proxy: boolean;
  sip_server: boolean;
}

export const OSINTPanel: React.FC<OSINTPanelProps> = ({ session }) => {
  const [osint, setOsint] = useState<OSINTData | null>(null);
  const [infra, setInfra] = useState<InfraData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!session || !session.src_ip) {
      setOsint(null);
      setInfra(null);
      return;
    }

    let active = true;
    setLoading(true);
    setError(null);

    async function fetchOSINTAndInfra() {
      try {
        const [osintRes, infraRes] = await Promise.all([
          supabase
            .from('osint_results')
            .select('*')
            .eq('target', session!.src_ip)
            .maybeSingle(),
          supabase
            .from('infrastructure')
            .select('*')
            .eq('ip', session!.src_ip)
            .maybeSingle(),
        ]);

        if (osintRes.error) throw osintRes.error;
        if (infraRes.error) throw infraRes.error;

        if (active) {
          setOsint(osintRes.data as OSINTData | null);
          setInfra(infraRes.data as InfraData | null);
        }
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to fetch OSINT datasets');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchOSINTAndInfra();

    return () => {
      active = false;
    };
  }, [session]);

  const getGoogleHitsCount = () => {
    if (!osint || !osint.google_pse_hits) return 0;
    const items = osint.google_pse_hits.items || [];
    return items.length;
  };

  // CrowdSec calculations
  const getCrowdSecDetails = () => {
    const decisions = osint?.crowdsec_data || [];
    const decisionTypes = Array.from(new Set(decisions.map((d: any) => d.type || 'unknown')));
    return {
      banCount: decisions.length,
      decisionTypes,
    };
  };

  // MISP calculations
  const getMISPDetails = () => {
    const attributes = osint?.misp_data || [];
    const eventIds = new Set(attributes.map((a: any) => a.event_id).filter(Boolean));
    const tagNames = new Set<string>();
    attributes.forEach((attr: any) => {
      if (attr.Tag && Array.isArray(attr.Tag)) {
        attr.Tag.forEach((t: any) => t.name && tagNames.add(t.name));
      }
      if (attr.Event && attr.Event.Tag && Array.isArray(attr.Event.Tag)) {
        attr.Event.Tag.forEach((t: any) => t.name && tagNames.add(t.name));
      }
    });
    return {
      eventCount: eventIds.size,
      threatTags: Array.from(tagNames),
    };
  };

  const renderCombinedClassificationHeader = () => {
    if (!osint) return null;
    const classification = osint.combined_classification || 'unknown';

    let cardBg = 'bg-slate-900/60 border-slate-800';
    let iconColor = 'text-slate-400';
    let label = 'Unknown';
    let badgeStyle = 'bg-slate-950/60 text-slate-400 border-slate-800';
    let description = 'Insufficient thread data gathered to finalize classification.';
    let IconComponent = Radar;

    if (classification === 'malicious') {
      cardBg = 'bg-rose-950/20 border-rose-900/40';
      iconColor = 'text-rose-400';
      label = 'Malicious';
      badgeStyle = 'bg-rose-950/60 text-rose-400 border-rose-800/40 animate-pulse';
      description = 'IP address confirmed malicious. Multiple threat feeds matching IOC signatures.';
      IconComponent = ShieldAlert;
    } else if (classification === 'benign') {
      cardBg = 'bg-emerald-950/20 border-emerald-900/40';
      iconColor = 'text-emerald-400';
      label = 'Benign';
      badgeStyle = 'bg-emerald-950/60 text-emerald-400 border-emerald-800/40';
      description = 'IP address verified clean across all verified threat intelligence nodes.';
      IconComponent = Shield;
    }

    return (
      <div className={`p-4 border rounded-xl flex items-start space-x-3.5 transition-all duration-300 ${cardBg}`}>
        <div className={`p-2.5 rounded-lg bg-slate-900/80 border border-slate-800/60 shrink-0 ${iconColor}`}>
          <IconComponent className="w-5 h-5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
              Combined Threat Intelligence
            </span>
            <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider border ${badgeStyle}`}>
              {label}
            </span>
          </div>
          <p className="text-[11px] text-slate-300 mt-1.5 leading-relaxed">
            {description}
          </p>
        </div>
      </div>
    );
  };

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center space-x-2 px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <Globe className="w-5 h-5 text-indigo-400" />
        <h2 className="text-base font-bold text-white tracking-wide">
          OSINT Threat Intelligence
        </h2>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-5 custom-scrollbar">
        {!session ? (
          <div className="flex flex-col items-center justify-center h-48 text-center border border-dashed border-slate-800 rounded-lg p-6">
            <ShieldAlert className="w-8 h-8 text-slate-600 mb-2" />
            <p className="text-xs font-semibold text-slate-400">Select Intercept Session</p>
            <p className="text-[10px] text-slate-500 mt-1">
              IP OSINT datasets populate in real time upon connection intercept.
            </p>
          </div>
        ) : (
          <>
            {loading && (
              <div className="flex flex-col items-center justify-center h-48 space-y-3">
                <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
                <p className="text-xs text-slate-400">Querying self-hosted intelligence nodes...</p>
              </div>
            )}

            {error && (
              <div className="p-3 text-xs text-red-400 border border-red-900/30 bg-red-950/20 rounded-lg">
                Query error: {error}
              </div>
            )}

            {!loading && !error && (
              <div className="space-y-4">
                {/* Target IP */}
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-slate-800/40 border border-slate-800">
                  <span className="text-xs font-semibold text-slate-300">Target IP Address</span>
                  <span className="font-mono text-xs font-extrabold text-indigo-400 bg-indigo-950/60 px-2 py-0.5 rounded border border-indigo-900/50 tracking-wider">
                    {session.src_ip}
                  </span>
                </div>

                {/* Combined Classification Row */}
                {renderCombinedClassificationHeader()}

                {/* Geo / ASN */}
                <div className="grid grid-cols-2 gap-3">
                  <div className="flex items-start p-3 bg-slate-900/50 border border-slate-800/80 rounded-xl">
                    <MapPin className="w-4 h-4 text-emerald-400 mr-2.5 mt-0.5" />
                    <div className="min-w-0">
                      <span className="text-[9px] uppercase font-bold tracking-widest text-slate-500">
                        Location
                      </span>
                      <p className="text-xs text-white font-semibold truncate mt-0.5">
                        {infra?.city ? `${infra.city}, ` : ''}
                        {infra?.country || 'Unenriched'}
                      </p>
                      {infra?.latitude && (
                        <span className="text-[9px] font-mono text-slate-400">
                          {infra.latitude.toFixed(4)}, {infra.longitude?.toFixed(4)}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-start p-3 bg-slate-900/50 border border-slate-800/80 rounded-xl">
                    <Building2 className="w-4 h-4 text-sky-400 mr-2.5 mt-0.5" />
                    <div className="min-w-0">
                      <span className="text-[9px] uppercase font-bold tracking-widest text-slate-500">
                        Autonomous System
                      </span>
                      <p className="text-xs text-white font-semibold truncate mt-0.5">
                        {infra?.asn || 'ASN Pending'}
                      </p>
                      <span className="text-[9px] text-slate-400 block truncate">
                        {infra?.asn_org || 'Fingerprinting owner...'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* AbuseIPDB */}
                <div className="p-4 bg-slate-900/50 border border-slate-800/80 rounded-xl space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                      AbuseIPDB Reputation
                    </span>
                    <span className="text-xs font-bold text-rose-400 bg-rose-950/40 border border-rose-900/30 px-2 py-0.5 rounded">
                      {osint?.abuseipdb_score ?? 0}% Abuse Score
                    </span>
                  </div>
                  <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      style={{ width: `${osint?.abuseipdb_score ?? 0}%` }}
                      className="h-full bg-gradient-to-r from-yellow-500 to-red-500 rounded-full"
                    />
                  </div>
                  <div className="flex justify-between items-center text-[10px] text-slate-400">
                    <span>
                      Reports: <b className="text-white">{osint?.abuseipdb_reports ?? 0} incidents</b>
                    </span>
                    <span className="font-semibold text-slate-500">Confidence Threshold</span>
                  </div>
                </div>

                {/* CrowdSec Threat Intel */}
                <div className="p-4 bg-slate-900/50 border border-slate-800/80 rounded-xl space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <Shield className="w-4 h-4 text-orange-400" />
                      <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                        CrowdSec Threat Intel
                      </span>
                    </div>
                    {osint?.crowdsec_classification === 'malicious' ? (
                      <span className="inline-flex items-center gap-1 bg-rose-950/60 text-rose-400 border border-rose-800/40 px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider animate-pulse">
                        <AlertOctagon className="w-3 h-3" />
                        ACTIVE BAN
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 bg-emerald-950/60 text-emerald-400 border border-emerald-800/40 px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider">
                        <CheckCircle2 className="w-3 h-3" />
                        Clean
                      </span>
                    )}
                  </div>

                  {osint?.crowdsec_classification === 'malicious' ? (
                    <div className="space-y-2.5">
                      <p className="text-sm font-bold text-rose-300">
                        {getCrowdSecDetails().banCount}{' '}
                        <span className="font-normal text-slate-400 text-xs">active decisions</span>
                      </p>
                      {getCrowdSecDetails().decisionTypes.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {getCrowdSecDetails().decisionTypes.map((dtype, idx) => (
                            <span
                              key={idx}
                              className="bg-rose-950/50 text-rose-400 border border-rose-800/40 px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold uppercase"
                            >
                              {dtype}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      No active ban decisions found in CrowdSec community blocklist.
                    </p>
                  )}
                </div>

                {/* MISP Threat Database */}
                <div className="p-4 bg-slate-900/50 border border-slate-800/80 rounded-xl space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <Database className="w-4 h-4 text-purple-400" />
                      <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                        MISP Threat Database
                      </span>
                    </div>
                    {osint?.misp_classification === 'malicious' ? (
                      <span className="inline-flex items-center gap-1 bg-rose-950/60 text-rose-400 border border-rose-800/40 px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider animate-pulse">
                        <AlertOctagon className="w-3 h-3" />
                        IOC MATCH
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 bg-emerald-950/60 text-emerald-400 border border-emerald-800/40 px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider">
                        <CheckCircle2 className="w-3 h-3" />
                        Not in database
                      </span>
                    )}
                  </div>

                  {osint?.misp_classification === 'malicious' ? (
                    <div className="space-y-2.5">
                      <p className="text-xs text-slate-300">
                        Found in{' '}
                        <span className="font-bold text-rose-300">{getMISPDetails().eventCount}</span>{' '}
                        threat events
                      </p>
                      {getMISPDetails().threatTags.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {getMISPDetails().threatTags.slice(0, 5).map((tag, idx) => (
                            <span
                              key={idx}
                              className="inline-flex items-center gap-1 bg-purple-950/50 text-purple-300 border border-purple-800/40 px-1.5 py-0.5 rounded-full text-[9px] font-semibold"
                            >
                              <Tag className="w-2.5 h-2.5" />
                              {tag.length > 30 ? tag.substring(0, 30) + '…' : tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      No matching IOCs found in the self-hosted MISP threat database.
                    </p>
                  )}
                </div>

                {/* SpiderFoot OSINT */}
                <div className="p-4 bg-slate-900/50 border border-slate-800/80 rounded-xl space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <Radar className="w-4 h-4 text-indigo-400" />
                      <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                        SpiderFoot OSINT
                      </span>
                    </div>
                    {osint?.spiderfoot_classification === 'malicious' ? (
                      <span className="inline-flex items-center gap-1 bg-rose-950/60 text-rose-400 border border-rose-800/40 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider animate-pulse">
                        <AlertOctagon className="w-3 h-3" />
                        MALICIOUS
                      </span>
                    ) : osint?.spiderfoot_classification === 'benign' ? (
                      <span className="inline-flex items-center gap-1 bg-emerald-950/60 text-emerald-400 border border-emerald-800/40 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider">
                        <CheckCircle2 className="w-3 h-3" />
                        BENIGN
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 bg-slate-800/60 text-slate-400 border border-slate-700/40 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider">
                        <Radar className="w-3 h-3" />
                        UNKNOWN
                      </span>
                    )}
                  </div>

                  {osint?.spiderfoot_scan_id ? (
                    <div className="space-y-3">
                      {/* Scan ID */}
                      <p className="font-mono text-[9px] text-slate-500 bg-slate-800/60 px-2 py-1 rounded border border-slate-700/50 truncate">
                        Scan ID: {osint.spiderfoot_scan_id}
                      </p>

                      {/* Hit count */}
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] text-slate-400">Total findings</span>
                        <span className="text-sm font-extrabold text-indigo-300 bg-indigo-950/50 px-2 py-0.5 rounded border border-indigo-800/40 font-mono">
                          {osint.spiderfoot_data?.length ?? 0}
                        </span>
                      </div>

                      {/* Top findings list */}
                      {osint.spiderfoot_data && osint.spiderfoot_data.length > 0 && (
                        <div className="space-y-1.5 max-h-48 overflow-y-auto custom-scrollbar pr-1">
                          {osint.spiderfoot_data.slice(0, 10).map((finding: any, idx: number) => {
                            const eventType =
                              finding[4] ||
                              finding.type ||
                              finding.eventType ||
                              'UNKNOWN';
                            const eventData =
                              finding[1] ||
                              finding.data ||
                              finding.eventData ||
                              '';
                            const dataStr = String(eventData);
                            const truncated =
                              dataStr.length > 60
                                ? dataStr.substring(0, 60) + '…'
                                : dataStr;
                            return (
                              <div
                                key={idx}
                                className="flex items-start gap-2 p-1.5 rounded bg-slate-800/40 border border-slate-800/60"
                              >
                                <span className="text-[9px] font-mono font-bold text-indigo-400 uppercase shrink-0 mt-0.5 leading-tight">
                                  {String(eventType).substring(0, 20)}
                                </span>
                                <span className="text-[9px] text-slate-400 font-mono leading-tight break-all">
                                  {truncated}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      No SpiderFoot scan data available for this IP yet.
                    </p>
                  )}
                </div>

                {/* Port Intelligence */}
                <div className="p-4 bg-slate-900/50 border border-slate-800/80 rounded-xl space-y-3">
                  <div className="flex items-center space-x-2">
                    <Network className="w-4 h-4 text-cyan-400" />
                    <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                      Port Intelligence
                    </span>
                  </div>

                  {osint?.self_hosted_open_ports && osint.self_hosted_open_ports.length > 0 ? (
                    <div className="space-y-3">
                      {/* Open ports */}
                      <div>
                        <p className="text-[9px] uppercase font-bold tracking-widest text-slate-500 mb-1.5">
                          Open Ports
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {osint.self_hosted_open_ports.map((port, idx) => {
                            const isRisk = osint.self_hosted_risk_ports?.includes(port);
                            return (
                              <span
                                key={idx}
                                className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border ${
                                  isRisk
                                    ? 'bg-rose-950/50 text-rose-400 border-rose-800/40'
                                    : 'bg-slate-800/60 text-slate-300 border-slate-700/50'
                                }`}
                              >
                                {isRisk && <AlertTriangle className="w-2.5 h-2.5" />}
                                {port}
                              </span>
                            );
                          })}
                        </div>
                      </div>

                      {/* Risk ports callout */}
                      {osint.self_hosted_risk_ports && osint.self_hosted_risk_ports.length > 0 && (
                        <div>
                          <p className="text-[9px] uppercase font-bold tracking-widest text-rose-500 mb-1.5">
                            High-Risk Ports
                          </p>
                          <div className="flex flex-wrap gap-1.5">
                            {osint.self_hosted_risk_ports.map((port, idx) => (
                              <span
                                key={idx}
                                className="inline-flex items-center gap-1 bg-rose-950/60 text-rose-400 border border-rose-800/40 px-2 py-0.5 rounded-full text-[9px] font-mono font-bold"
                              >
                                <AlertTriangle className="w-2.5 h-2.5" />
                                {port}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Detected services */}
                      {osint.self_hosted_services && osint.self_hosted_services.length > 0 && (
                        <div>
                          <p className="text-[9px] uppercase font-bold tracking-widest text-slate-500 mb-1.5">
                            Detected Services
                          </p>
                          <div className="space-y-1">
                            {osint.self_hosted_services.slice(0, 5).map((svc, idx) => (
                              <p
                                key={idx}
                                className="text-[9px] font-mono text-slate-400 bg-slate-800/40 px-2 py-0.5 rounded border border-slate-700/40 truncate"
                              >
                                {svc}
                              </p>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      No port scan data available yet. Port data is extracted from SpiderFoot OSINT results.
                    </p>
                  )}
                </div>

                {/* Infrastructure Flags */}
                <div className="grid grid-cols-2 gap-2">
                  <div className="flex items-center justify-between p-2.5 rounded-lg border border-slate-800/80 bg-slate-900/50">
                    <div className="flex items-center space-x-1.5 text-xs text-slate-300">
                      <Cpu className="w-3.5 h-3.5 text-indigo-400" />
                      <span>VPS Host</span>
                    </div>
                    {infra?.is_vps ? (
                      <AlertOctagon className="w-4 h-4 text-[#ef4444]" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                    )}
                  </div>

                  <div className="flex items-center justify-between p-2.5 rounded-lg border border-slate-800/80 bg-slate-900/50">
                    <div className="flex items-center space-x-1.5 text-xs text-slate-300">
                      <Cpu className="w-3.5 h-3.5 text-indigo-400" />
                      <span>SIP server</span>
                    </div>
                    {infra?.sip_server ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-slate-600" />
                    )}
                  </div>

                  <div className="flex items-center justify-between p-2.5 rounded-lg border border-slate-800/80 bg-slate-900/50">
                    <div className="flex items-center space-x-1.5 text-xs text-slate-300">
                      <Cpu className="w-3.5 h-3.5 text-indigo-400" />
                      <span>TOR node</span>
                    </div>
                    {infra?.is_tor ? (
                      <AlertOctagon className="w-4 h-4 text-[#ef4444]" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                    )}
                  </div>

                  <div className="flex items-center justify-between p-2.5 rounded-lg border border-slate-800/80 bg-slate-900/50">
                    <div className="flex items-center space-x-1.5 text-xs text-slate-300">
                      <Cpu className="w-3.5 h-3.5 text-indigo-400" />
                      <span>Proxy Route</span>
                    </div>
                    {infra?.is_proxy ? (
                      <AlertOctagon className="w-4 h-4 text-[#ef4444]" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                    )}
                  </div>
                </div>

                {/* Public DB Mentions */}
                <div className="flex items-center justify-between p-3 rounded-xl border border-slate-800/80 bg-slate-900/50">
                  <div className="flex items-center space-x-2 text-xs text-slate-300">
                    <Search className="w-4 h-4 text-sky-400" />
                    <span>Public DB &amp; Fraud Index Mentions</span>
                  </div>
                  <span className="text-xs font-extrabold text-white bg-slate-800 border border-slate-700/60 px-2 py-0.5 rounded font-mono">
                    {getGoogleHitsCount()} hits
                  </span>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
