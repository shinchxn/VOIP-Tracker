import React, { useState } from 'react';
import { SessionsPanel } from './panels/SessionsPanel';
import { AlertsFeed } from './panels/AlertsFeed';
import { FraudMeter } from './panels/FraudMeter';
import { OSINTPanel } from './panels/OSINTPanel';
import { PortTable } from './panels/PortTable';
import { BehaviorFeed } from './panels/BehaviorFeed';
import { InfraMap } from './panels/InfraMap';
import { ReportPanel } from './panels/ReportPanel';
import { PcapUploader } from './upload/PcapUploader';
import { LiveIndicator } from './shared/LiveIndicator';
import { useAlerts } from '../hooks/useAlerts';
import { Session } from '../hooks/useSessions';
import { Shield, Bell, Network, Terminal, Users } from 'lucide-react';

export const Dashboard: React.FC = () => {
  const [selectedSession, setSelectedSession] = useState<Session | null>(null);
  const { alerts } = useAlerts();

  const unreadAlertsCount = alerts.filter((a) => !a.is_read).length;

  return (
    <div className="min-h-screen bg-[#0f1117] text-slate-100 flex flex-col font-sans select-none antialiased">
      {/* Top Navigation Bar */}
      <header className="sticky top-0 z-50 flex items-center justify-between px-6 py-4 bg-[#0f1117]/80 backdrop-blur-md border-b border-slate-800/80">
        <div className="flex items-center space-x-3.5">
          <div className="p-2.5 bg-gradient-to-br from-indigo-500 to-purple-600 rounded-xl shadow-[0_0_15px_rgba(99,102,241,0.3)]">
            <Shield className="w-5 h-5 text-white" />
          </div>
          <div>
            <h1 className="text-base font-extrabold tracking-wider text-white uppercase flex items-center">
              VoIP Threat Intelligence Platform
              <span className="ml-2 px-1.5 py-0.5 text-[8px] bg-indigo-950 text-indigo-300 font-extrabold rounded-md border border-indigo-800/35 uppercase tracking-widest">
                v1.0
              </span>
            </h1>
            <p className="text-[10px] font-semibold text-indigo-300 uppercase tracking-widest mt-0.5">
              Federal Law Enforcement Agency Wiretap Interface
            </p>
          </div>
        </div>

        <div className="flex items-center space-x-4">
          <LiveIndicator />
          
          {/* Alerts Bell */}
          <div className="relative p-2.5 bg-slate-900/60 rounded-xl border border-slate-800 hover:border-slate-700/80 transition-all duration-300 cursor-pointer">
            <Bell className="w-4.5 h-4.5 text-slate-350" />
            {unreadAlertsCount > 0 && (
              <span className="absolute -top-1 -right-1 flex h-4 w-4 items-center justify-center rounded-full bg-rose-500 text-[9px] font-bold text-white shadow-[0_0_8px_rgba(244,63,94,0.4)]">
                {unreadAlertsCount}
              </span>
            )}
          </div>
        </div>
      </header>

      {/* Main Grid Dashboard */}
      <main className="flex-1 p-6 space-y-6 max-w-[1600px] w-full mx-auto">
        
        {/* Core Layout Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
          
          {/* Left Column: Intercept Feed (3/12 cols) */}
          <div className="lg:col-span-3 lg:h-[680px]">
            <SessionsPanel
              onSessionSelect={setSelectedSession}
              selectedSessionId={selectedSession?.id}
            />
          </div>

          {/* Middle Columns: Telemetry, Ports, OSINT & Behavioral logs (6/12 cols) */}
          <div className="lg:col-span-6 flex flex-col space-y-6">
            
            {/* OSINT & Ports side-by-side */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 md:h-[350px]">
              <OSINTPanel session={selectedSession} />
              <PortTable session={selectedSession} />
            </div>

            {/* Behavioral Logs below them */}
            <div className="h-[304px]">
              <BehaviorFeed session={selectedSession} />
            </div>

          </div>

          {/* Right Column: Alerts & Fraud Analysis (3/12 cols) */}
          <div className="lg:col-span-3 flex flex-col space-y-6 lg:h-[680px]">
            <div className="flex-1 min-h-[300px]">
              <AlertsFeed />
            </div>
            <div className="flex-1 min-h-[356px]">
              <FraudMeter session={selectedSession} />
            </div>
          </div>

        </div>

        {/* Infrastructure Relationship Network */}
        <div className="w-full min-h-[460px]">
          <InfraMap session={selectedSession} />
        </div>

        {/* Bottom Section: Report Generation & PCAP Uploader */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 min-h-[260px]">
          <ReportPanel sessionId={selectedSession?.id} />
          <PcapUploader />
        </div>

      </main>

      {/* Footer Status Bar */}
      <footer className="px-6 py-3 border-t border-slate-800/80 bg-slate-950/40 text-[10px] text-slate-500 flex items-center justify-between font-mono">
        <div className="flex items-center space-x-2">
          <Terminal className="w-3.5 h-3.5 text-indigo-400" />
          <span>STATUS: SECURE WEBSOCKET LINK ESTABLISHED // SEC-LEVEL 4</span>
        </div>
        <div className="flex items-center space-x-4">
          <span>PORT: 443</span>
          <span>SYSTEM TIME: {new Date().toLocaleDateString()}</span>
        </div>
      </footer>
    </div>
  );
};
