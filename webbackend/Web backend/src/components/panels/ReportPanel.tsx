import React, { useState } from 'react';
import { supabase } from '../../lib/supabase';
import { FileText, Download, CheckCircle, RefreshCw, AlertTriangle, ShieldCheck } from 'lucide-react';
import { toast } from 'react-hot-toast';

interface ReportPanelProps {
  sessionId?: string;
}

export const ReportPanel: React.FC<ReportPanelProps> = ({ sessionId }) => {
  const [notes, setNotes] = useState('');
  const [generating, setGenerating] = useState(false);
  const [reportResult, setReportResult] = useState<{ case_id: string; json_url: string } | null>(null);

  const handleGenerateReport = async () => {
    if (!sessionId) {
      toast.error('No active session selected.');
      return;
    }

    setGenerating(true);
    setReportResult(null);

    const loader = toast.loading('Querying all tables & uploading LEA report...');

    try {
      const { data, error } = await supabase.functions.invoke('generate-report', {
        body: {
          session_id: sessionId,
          analyst_notes: notes,
        },
      });

      if (error) throw error;
      if (data?.error) throw new Error(data.error);

      setReportResult({
        case_id: data.case_id,
        json_url: data.json_url,
      });

      toast.success('Investigation report compiled successfully!', { id: loader });
    } catch (err: any) {
      console.error(err);
      toast.error(`Report failure: ${err.message || 'Unknown backend error'}`, { id: loader });
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="flex flex-col h-full bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden backdrop-blur-md">
      {/* Header */}
      <div className="flex items-center space-x-2 px-5 py-4 border-b border-slate-800/80 bg-slate-900/50">
        <FileText className="w-5 h-5 text-indigo-400" />
        <h2 className="text-base font-bold text-white tracking-wide">
          LEA Investigation Report Compiler
        </h2>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4 custom-scrollbar">
        {!sessionId ? (
          <div className="flex flex-col items-center justify-center h-48 text-center border border-dashed border-slate-800 rounded-lg p-6">
            <AlertTriangle className="w-8 h-8 text-slate-600 mb-2" />
            <p className="text-xs font-semibold text-slate-400">Select Intercept Session</p>
            <p className="text-[10px] text-slate-500 mt-1">Select an active line to write analyst notes and compile a court-admissible report.</p>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-col space-y-1.5">
              <label className="text-[10px] uppercase font-bold tracking-widest text-slate-400">
                Analyst Case Notes & Evidence Log
              </label>
              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Document suspect identification, VoIP spoofing patterns, threat actor details, and case evidence reference..."
                className="w-full h-24 bg-slate-950/40 text-slate-200 border border-slate-850 rounded-xl p-3.5 text-xs font-medium placeholder-slate-600 focus:outline-none focus:border-indigo-500/50 focus:ring-1 focus:ring-indigo-500/30 transition-all duration-300 resize-none"
                disabled={generating}
              />
            </div>

            {/* Action Buttons */}
            <div className="flex items-center space-x-3">
              <button
                onClick={handleGenerateReport}
                disabled={generating}
                className="flex-1 flex items-center justify-center space-x-2 bg-indigo-650 hover:bg-indigo-600 active:bg-indigo-750 text-white font-bold py-2.5 px-4 rounded-xl border border-indigo-500/35 transition-all duration-300 shadow-[0_0_15px_rgba(99,102,241,0.18)] hover:shadow-[0_0_20px_rgba(99,102,241,0.3)] disabled:opacity-50 disabled:cursor-not-allowed select-none text-xs"
              >
                {generating ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Compiling Report...</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-4 h-4" />
                    <span>Generate LEA Report</span>
                  </>
                )}
              </button>

              {reportResult && (
                <a
                  href={reportResult.json_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center justify-center space-x-1.5 bg-emerald-950/50 hover:bg-emerald-900 text-emerald-400 font-bold py-2.5 px-4 rounded-xl border border-emerald-500/30 transition-all duration-300 select-none text-xs hover:text-white"
                >
                  <Download className="w-4 h-4" />
                  <span>Download JSON</span>
                </a>
              )}
            </div>

            {/* Compiled Report Result Info */}
            {reportResult && (
              <div className="flex items-start p-4 rounded-xl bg-slate-950/30 border border-slate-800/80 animate-fadeIn space-x-3.5">
                <CheckCircle className="w-5 h-5 text-emerald-500 flex-shrink-0 mt-0.5" />
                <div className="min-w-0">
                  <span className="text-[9px] uppercase font-bold text-slate-500 tracking-wider">Report Authenticated</span>
                  <h4 className="text-xs font-bold text-white mt-0.5">
                    Case Reference Number
                  </h4>
                  <p className="font-mono text-sm font-extrabold text-indigo-400 mt-1 select-all tracking-wider">
                    {reportResult.case_id}
                  </p>
                  <p className="text-[10px] text-slate-400 mt-1.5 leading-relaxed">
                    JSON report successfully hashed and stored in storage partition <code className="text-slate-300 font-mono text-[9px]">investigation-reports</code>.
                  </p>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
