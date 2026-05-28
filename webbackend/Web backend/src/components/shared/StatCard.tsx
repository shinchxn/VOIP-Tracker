import React from 'react';

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon?: React.ReactNode;
  accent?: 'low' | 'moderate' | 'high' | 'critical' | 'blue' | 'gray';
  className?: string;
}

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  subtitle,
  icon,
  accent = 'gray',
  className = '',
}) => {
  let accentBorder = 'border-slate-800';
  let glowColor = '';

  switch (accent) {
    case 'critical':
      accentBorder = 'border-l-4 border-l-[#7c3aed] border-y-slate-800 border-r-slate-800';
      glowColor = 'group-hover:shadow-[0_0_20px_rgba(124,58,237,0.15)]';
      break;
    case 'high':
      accentBorder = 'border-l-4 border-l-[#ef4444] border-y-slate-800 border-r-slate-800';
      glowColor = 'group-hover:shadow-[0_0_20px_rgba(239,68,68,0.15)]';
      break;
    case 'moderate':
      accentBorder = 'border-l-4 border-l-[#f59e0b] border-y-slate-800 border-r-slate-800';
      glowColor = 'group-hover:shadow-[0_0_20px_rgba(245,158,11,0.15)]';
      break;
    case 'low':
      accentBorder = 'border-l-4 border-l-[#22c55e] border-y-slate-800 border-r-slate-800';
      glowColor = 'group-hover:shadow-[0_0_20px_rgba(34,197,94,0.15)]';
      break;
    case 'blue':
      accentBorder = 'border-l-4 border-l-sky-500 border-y-slate-800 border-r-slate-800';
      glowColor = 'group-hover:shadow-[0_0_20px_rgba(14,165,233,0.15)]';
      break;
    case 'gray':
    default:
      accentBorder = 'border-slate-800 hover:border-slate-700';
      break;
  }

  return (
    <div
      className={`group relative overflow-hidden bg-slate-900/60 backdrop-blur-md rounded-xl p-5 border transition-all duration-300 ${accentBorder} ${glowColor} ${className}`}
    >
      <div className="absolute top-0 right-0 w-24 h-24 bg-gradient-to-br from-white/[0.03] to-transparent pointer-events-none rounded-bl-full" />
      
      <div className="flex items-center justify-between">
        <span className="text-sm font-medium text-slate-400 tracking-wider uppercase">
          {title}
        </span>
        {icon && (
          <div className="p-2 rounded-lg bg-slate-800/80 text-slate-300 group-hover:text-white transition-colors duration-300">
            {icon}
          </div>
        )}
      </div>

      <div className="mt-3">
        <h3 className="text-2xl font-bold text-white tracking-tight leading-none">
          {value}
        </h3>
        {subtitle && (
          <p className="mt-1.5 text-xs font-normal text-slate-400">
            {subtitle}
          </p>
        )}
      </div>
    </div>
  );
};
