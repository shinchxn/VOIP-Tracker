import React from 'react';
import { useFraudScore, FraudScore } from '../../hooks/useFraudScore';
import { Session } from '../../hooks/useSessions';
import { RiskBadge } from '../shared/RiskBadge';
import { RadialBarChart, RadialBar, PolarAngleAxis, ResponsiveContainer } from 'recharts';
import { ShieldAlert, Fingerprint } from 'lucide-react';

interface FraudMeterProps {
  session: Session | null;
}

export const FraudMeter: React.FC<FraudMeterProps> = ({ session }) => {
  const { fraudScore, loading, error } = useFraudScore(session?.id);

  // Fallbacks using session values if fraudScore is not available yet
  const score = fraudScore ? fraudScore.total_score : (session?.risk_score ?? 0);
  const riskLevel = fraudScore ? fraudScore.risk_level : (session?.risk_level ?? 'LOW');
  const scoreBreakdown = fraudScore?.score_breakdown || {};
  const flagsTriggered = fraudScore?.flags_triggered || [];

  // Color mapping based on risk level
  const getRiskColor = (level: string) => {
    switch (level.toUpperCase()) {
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

  const threatColor = getRiskColor(riskLevel);

  // Data for Recharts gauge
  const chartData = [
    {
      name: 'Score',
      value: score,
      fill: threatColor,
    },
  ];

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center space-x-2 px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <Fingerprint className="w-5 h-5 text-indigo-400" />
        <h2 className="text-base font-bold text-white tracking-wide">
          Behavioral Fraud Core
        </h2>
      </div>

      {/* Main Meter */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4 custom-scrollbar">
        {!session ? (
          <div className="flex flex-col items-center justify-center h-48 text-center border border-dashed border-slate-800 rounded-lg p-6">
            <ShieldAlert className="w-8 h-8 text-slate-600 mb-2" />
            <p className="text-xs font-semibold text-slate-400">Select Intercept Session</p>
            <p className="text-[10px] text-slate-500 mt-1">Select an active line from the feed to analyze malicious metrics.</p>
          </div>
        ) : (
          <>
            {loading && (
              <div className="flex flex-col items-center justify-center h-48 space-y-3">
                <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
                <p className="text-xs text-slate-400">Recalculating fraud matrix...</p>
              </div>
            )}

            {!loading && (
              <div className="flex flex-col items-center">
                {/* Recharts Gauge Container */}
                <div className="relative w-44 h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <RadialBarChart
                      cx="50%"
                      cy="50%"
                      innerRadius="80%"
                      outerRadius="100%"
                      barSize={12}
                      data={chartData}
                      startAngle={225}
                      endAngle={-45}
                    >
                      <PolarAngleAxis
                        type="number"
                        domain={[0, 100]}
                        angleAxisId={0}
                        tick={false}
                      />
                      <RadialBar
                        background={{ fill: '#1e293b' }}
                        dataKey="value"
                        cornerRadius={10}
                      />
                    </RadialBarChart>
                  </ResponsiveContainer>
                  
                  {/* Gauge Value Overlay */}
                  <div className="absolute inset-0 flex flex-col items-center justify-center">
                    <span className="text-3xl font-extrabold text-white tracking-tight">
                      {score}
                    </span>
                    <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400 mt-0.5">
                      Threat Score
                    </span>
                  </div>
                </div>

                {/* Risk Level Badge */}
                <div className="mt-2 text-center">
                  <RiskBadge level={riskLevel} />
                </div>

                {/* Flags Breakdown */}
                <div className="w-full mt-6 space-y-3.5">
                  <div className="flex items-center justify-between border-b border-slate-800/60 pb-2">
                    <span className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                      Behavioral Indicators
                    </span>
                    <span className="text-[10px] bg-slate-800 text-slate-300 font-semibold px-2 py-0.5 rounded-full border border-slate-700/50">
                      {flagsTriggered.length} Triggered
                    </span>
                  </div>

                  {flagsTriggered.length === 0 ? (
                    <div className="text-center py-4 border border-slate-800/40 rounded-lg bg-slate-900/10">
                      <p className="text-[10px] text-slate-500 font-semibold uppercase tracking-wider">No behavioral flags registered</p>
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {flagsTriggered.map((flag) => {
                        const weight = scoreBreakdown[flag] || 0;
                        const barWidth = `${Math.min(100, Math.max(10, weight * 3))}%`;
                        return (
                          <div key={flag} className="flex flex-col">
                            <div className="flex items-center justify-between text-xs mb-1">
                              <span className="font-mono text-white text-[11px] font-medium truncate max-w-[190px]">
                                {flag.replace(/_/g, ' ')}
                              </span>
                              <span className="font-semibold text-slate-400 text-[10px]">
                                +{weight} pts
                              </span>
                            </div>
                            <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                              <div
                                style={{
                                  width: barWidth,
                                  backgroundColor: threatColor,
                                }}
                                className="h-full rounded-full transition-all duration-500 shadow-[0_0_8px_rgba(99,102,241,0.2)]"
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
