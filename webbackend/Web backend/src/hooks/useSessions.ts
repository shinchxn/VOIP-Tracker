import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabase';

export interface Session {
  id: string;
  created_at: string;
  call_id: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  src_port: number | null;
  dst_port: number | null;
  sip_domain: string | null;
  provider: string | null;
  provider_confidence: number | null;
  platform_type: 'disposable' | 'enterprise' | 'consumer' | null;
  risk_score: number;
  risk_level: 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';
  status: 'active' | 'ended' | 'flagged';
  duration_sec: number | null;
  protocol: 'SIP' | 'RTP' | 'STUN' | 'WebRTC' | null;
}

export function useSessions() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function fetchInitialSessions() {
      try {
        const { data, error: fetchError } = await supabase
          .from('sessions')
          .select('*')
          .order('created_at', { ascending: false })
          .limit(20);

        if (fetchError) throw fetchError;
        if (active) {
          setSessions((data as Session[]) || []);
        }
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to fetch sessions');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchInitialSessions();

    const channel = supabase
      .channel(`live-sessions-${Math.random()}`)
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: 'sessions',
        },
        (payload) => {
          if (payload.eventType === 'INSERT') {
            const newSession = payload.new as Session;
            setSessions((prev) => {
              // Avoid duplicates if real-time fires twice
              if (prev.some((s) => s.id === newSession.id)) return prev;
              return [newSession, ...prev].slice(0, 20);
            });
          } else if (payload.eventType === 'UPDATE') {
            const updatedSession = payload.new as Session;
            setSessions((prev) =>
              prev.map((s) => (s.id === updatedSession.id ? updatedSession : s))
            );
          } else if (payload.eventType === 'DELETE') {
            const deletedId = (payload.old as { id: string }).id;
            setSessions((prev) => prev.filter((s) => s.id !== deletedId));
          }
        }
      )
      .subscribe();

    return () => {
      active = false;
      supabase.removeChannel(channel);
    };
  }, []);

  return { sessions, loading, error };
}
