import React, { useEffect, useRef, useState } from 'react';
import { supabase } from '../../lib/supabase';
import { Session } from '../../hooks/useSessions';
import cytoscape from 'cytoscape';
import { Network, HelpCircle, AlertTriangle } from 'lucide-react';

interface InfraMapProps {
  session: Session | null;
}

export const InfraMap: React.FC<InfraMapProps> = ({ session }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!session || !containerRef.current) return;

    let active = true;
    setLoading(true);
    setError(null);

    async function fetchGraphData() {
      try {
        const [infraRes, sipRes, portRes] = await Promise.all([
          supabase.from('infrastructure').select('*').eq('ip', session.src_ip).maybeSingle(),
          supabase.from('sip_analysis').select('*').eq('session_id', session.id).maybeSingle(),
          supabase.from('port_scan_results').select('*').eq('session_id', session.id).maybeSingle(),
        ]);

        if (infraRes.error) throw infraRes.error;
        if (sipRes.error) throw sipRes.error;
        if (portRes.error) throw portRes.error;

        if (!active) return;

        const infra = infraRes.data as any;
        const sip = sipRes.data as any;
        const port = portRes.data as any;

        // Build Nodes
        const nodes: any[] = [];
        const edges: any[] = [];

        // 1. Source IP Node
        const srcIp = session.src_ip || 'Source IP';
        nodes.push({
          data: {
            id: 'src_ip',
            label: `SRC: ${srcIp}`,
            type: 'ip',
            risk: session.risk_level,
            color: getThreatColor(session.risk_level),
          },
        });

        // 2. Destination IP Node
        const dstIp = session.dst_ip || 'Dest IP';
        nodes.push({
          data: {
            id: 'dst_ip',
            label: `DST: ${dstIp}`,
            type: 'ip',
            risk: 'LOW',
            color: '#22c55e', // Green for destination as we are focusing threat on source
          },
        });

        // Edges: calls
        edges.push({
          data: {
            id: 'edge_calls',
            source: 'src_ip',
            target: 'dst_ip',
            label: `CALL (${session.protocol || 'VoIP'})`,
          },
        });

        // 3. SIP Domain Node (if exists)
        const domain = session.sip_domain || sip?.from_uri?.split('@')[1]?.replace('>', '') || null;
        if (domain) {
          nodes.push({
            data: {
              id: 'sip_domain',
              label: `Domain: ${domain}`,
              type: 'domain',
              risk: 'MODERATE',
              color: '#f59e0b', // Amber
            },
          });

          // Edges: routes through
          edges.push({
            data: {
              id: 'edge_routes',
              source: 'src_ip',
              target: 'sip_domain',
              label: 'ROUTES VIA',
            },
          });
        }

        // 4. Detected Provider Node (if exists)
        const providerName = session.provider || 'Unknown';
        if (providerName !== 'Unknown') {
          const isDisposable = session.platform_type === 'disposable';
          nodes.push({
            data: {
              id: 'provider',
              label: `${providerName}\n(${session.platform_type || 'VoIP'})`,
              type: 'provider',
              risk: isDisposable ? 'HIGH' : 'LOW',
              color: isDisposable ? '#ef4444' : '#0ea5e9', // Red for disposable, Sky Blue for others
            },
          });

          // Edges: hosted by
          if (domain) {
            edges.push({
              data: {
                id: 'edge_hosted',
                source: 'sip_domain',
                target: 'provider',
                label: 'HOSTED BY',
              },
            });
          } else {
            edges.push({
              data: {
                id: 'edge_hosted_ip',
                source: 'src_ip',
                target: 'provider',
                label: 'RESOLVES TO',
              },
            });
          }
        }

        // 5. VPS/Hosting node (if VPS IP)
        if (infra?.hosting_provider || infra?.asn_org) {
          const hostLabel = infra.hosting_provider || infra.asn_org;
          nodes.push({
            data: {
              id: 'host_node',
              label: `Host: ${hostLabel}\n(${infra.asn || 'ASN'})`,
              type: 'host',
              risk: infra.is_vps || infra.is_datacenter ? 'HIGH' : 'LOW',
              color: infra.is_vps || infra.is_datacenter ? '#ef4444' : '#64748b',
            },
          });

          edges.push({
            data: {
              id: 'edge_asn',
              source: 'src_ip',
              target: 'host_node',
              label: 'ASN HOST',
            },
          });
        }

        // Initialize Cytoscape Instance
        const cy = cytoscape({
          container: containerRef.current,
          boxSelectionEnabled: false,
          autounselectify: true,
          style: [
            {
              selector: 'node',
              style: {
                content: 'data(label)',
                'text-valign': 'center',
                'text-halign': 'center',
                'font-family': 'monospace, sans-serif',
                'font-size': '10px',
                'font-weight': 'bold',
                color: '#ffffff',
                'background-color': 'data(color)',
                'border-color': '#1e293b',
                'border-width': 2,
                width: '100px',
                height: '100px',
                'text-wrap': 'wrap',
                'text-max-width': '80px',
                'overlay-opacity': 0,
                'transition-property': 'background-color, line-color',
                'transition-duration': 0.3,
              },
            },
            {
              selector: 'edge',
              style: {
                width: 2,
                'line-color': '#475569',
                'target-arrow-color': '#475569',
                'target-arrow-shape': 'triangle',
                'curve-style': 'bezier',
                label: 'data(label)',
                'font-family': 'monospace, sans-serif',
                'font-size': '8px',
                'font-weight': 'bold',
                color: '#94a3b8',
                'text-rotation': 'autorotate',
                'text-background-opacity': 0.8,
                'text-background-color': '#0f172a',
                'text-background-padding': '3px',
                'text-background-shape': 'roundrectangle',
                'line-style': 'solid',
              },
            },
            {
              selector: 'edge[id="edge_calls"]',
              style: {
                'line-style': 'dashed',
                'line-color': '#6366f1',
                'target-arrow-color': '#6366f1',
              },
            },
          ],
          elements: {
            nodes,
            edges,
          },
          layout: {
            name: 'cose',
            animate: true,
            idealEdgeLength: (edge: any) => 120,
            nodeOverlap: 20,
            refresh: 20,
            fit: true,
            padding: 30,
            randomize: false,
            componentSpacing: 100,
            nodeRepulsion: (node: any) => 400000,
            edgeElasticity: (edge: any) => 100,
            nestingFactor: 5,
            gravity: 80,
            numIter: 1000,
            initialTemp: 200,
            coolingFactor: 0.95,
            minTemp: 1.0,
          },
        });

        // Trigger refit on window resize
        const handleResize = () => {
          cy.resize();
          cy.fit();
        };
        window.addEventListener('resize', handleResize);

        return () => {
          window.removeEventListener('resize', handleResize);
        };
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to draw infrastructure graph');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchGraphData();

    return () => {
      active = false;
    };
  }, [session]);

  const getThreatColor = (level: string) => {
    switch (level?.toUpperCase()) {
      case 'CRITICAL':
        return '#7c3aed';
      case 'HIGH':
        return '#ef4444';
      case 'MODERATE':
        return '#f59e0b';
      case 'LOW':
      default:
        return '#22c55e';
    }
  };

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <div className="flex items-center space-x-2">
          <Network className="w-5 h-5 text-indigo-400" />
          <h2 className="text-base font-bold text-white tracking-wide">
            Infrastructure & Relational Graph
          </h2>
        </div>
      </div>

      {/* Map Body */}
      <div className="flex-1 flex flex-col md:flex-row relative min-h-[360px]">
        {!session ? (
          <div className="flex-1 flex flex-col items-center justify-center text-center p-6">
            <AlertTriangle className="w-8 h-8 text-slate-650 mb-2" />
            <p className="text-xs font-semibold text-slate-400">Relationship Mapping Inactive</p>
            <p className="text-[10px] text-slate-500 mt-1">Select an active VoIP channel to visualize network nodes and hosting providers.</p>
          </div>
        ) : (
          <>
            {loading && (
              <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950/60 z-10 space-y-3">
                <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
                <p className="text-xs text-slate-400 font-semibold uppercase tracking-wider">Compiling visual routing graph...</p>
              </div>
            )}

            {error && (
              <div className="absolute inset-x-4 top-4 p-3 text-xs text-red-400 border border-red-900/30 bg-red-950/20 rounded-lg z-10">
                Graph compilation failed: {error}
              </div>
            )}

            {/* Canvas Ref */}
            <div ref={containerRef} className="flex-1 h-full min-h-[300px] z-0 bg-slate-950/20" />

            {/* Legend Panel */}
            <div className="md:w-60 border-t md:border-t-0 md:border-l border-slate-800/80 bg-slate-900/40 p-4 space-y-3.5 select-none">
              <div className="flex items-center space-x-1.5 border-b border-slate-800 pb-2">
                <HelpCircle className="w-4 h-4 text-slate-400" />
                <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                  Graph Legend
                </span>
              </div>

              {/* Node Legend */}
              <div className="space-y-2 text-xs">
                <span className="text-[9px] uppercase font-bold text-slate-500 tracking-wider">Node Types</span>
                
                <div className="flex items-center space-x-2">
                  <span className="w-3 h-3 rounded bg-emerald-500 border border-slate-850" />
                  <span className="text-slate-300">Clean / Safe Node</span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="w-3 h-3 rounded bg-[#f59e0b] border border-slate-850" />
                  <span className="text-slate-300">Moderate Warning Node</span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="w-3 h-3 rounded bg-[#ef4444] border border-slate-850" />
                  <span className="text-slate-300">High Risk / Disposable IP</span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="w-3 h-3 rounded bg-[#7c3aed] border border-slate-850" />
                  <span className="text-slate-300">Critical Threat Node</span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="w-3 h-3 rounded bg-[#0ea5e9] border border-slate-850" />
                  <span className="text-slate-300">Consumer/Enterprise Provider</span>
                </div>
              </div>

              {/* Edge Legend */}
              <div className="space-y-2 text-xs border-t border-slate-800/85 pt-3">
                <span className="text-[9px] uppercase font-bold text-slate-500 tracking-wider">Edge Relationships</span>
                
                <div className="flex items-center space-x-2">
                  <span className="w-6 h-0.5 border-t border-dashed border-indigo-400" />
                  <span className="text-slate-350">Active VoIP Call Stream</span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="w-6 h-0.5 bg-slate-500" />
                  <span className="text-slate-350">Logical / Routing Link</span>
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
