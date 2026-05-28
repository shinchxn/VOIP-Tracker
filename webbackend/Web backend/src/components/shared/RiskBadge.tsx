import React from 'react';

interface RiskBadgeProps {
  level: string | undefined | null;
  className?: string;
}

export const RiskBadge: React.FC<RiskBadgeProps> = ({ level, className = '' }) => {
  const normLevel = (level || 'LOW').toUpperCase();

  let badgeStyle = '';
  switch (normLevel) {
    case 'CRITICAL':
      badgeStyle = 'bg-[rgba(124,58,237,0.15)] text-[#a78bfa] border border-[rgba(124,58,237,0.3)] shadow-[0_0_8px_rgba(124,58,237,0.2)]';
      break;
    case 'HIGH':
      badgeStyle = 'bg-[rgba(239,68,68,0.15)] text-[#fca5a5] border border-[rgba(239,68,68,0.3)] shadow-[0_0_8px_rgba(239,68,68,0.2)]';
      break;
    case 'MODERATE':
      badgeStyle = 'bg-[rgba(245,158,11,0.15)] text-[#fde047] border border-[rgba(245,158,11,0.3)] shadow-[0_0_8px_rgba(245,158,11,0.2)]';
      break;
    case 'LOW':
    default:
      badgeStyle = 'bg-[rgba(34,197,94,0.15)] text-[#86efac] border border-[rgba(34,197,94,0.3)] shadow-[0_0_8px_rgba(34,197,94,0.2)]';
      break;
  }

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wider uppercase transition-all duration-300 ${badgeStyle} ${className}`}
    >
      <span className="w-1.5 h-1.5 mr-1.5 rounded-full bg-current animate-pulse" />
      {normLevel}
    </span>
  );
};
