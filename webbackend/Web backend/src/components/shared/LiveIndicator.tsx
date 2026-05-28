import React from 'react';

interface LiveIndicatorProps {
  className?: string;
}

export const LiveIndicator: React.FC<LiveIndicatorProps> = ({ className = '' }) => {
  return (
    <div
      className={`inline-flex items-center px-3 py-1 rounded-full bg-emerald-950/40 border border-emerald-500/25 backdrop-blur-sm select-none hover:border-emerald-500/40 transition-all duration-300 ${className}`}
      title="Connected to Supabase Realtime Channels"
    >
      <span className="relative flex h-2 w-2 mr-2">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
        <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
      </span>
      <span className="text-xs font-semibold text-emerald-400 uppercase tracking-widest">
        Live Connection
      </span>
    </div>
  );
};
