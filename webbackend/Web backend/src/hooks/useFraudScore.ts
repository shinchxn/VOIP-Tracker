import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabase';

export interface FraudScore {
  id: string;
  session_id: string;
  total_score: number;
  risk_level: 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';
  score_breakdown: Record<string, number>;
  flags_triggered: string[];
  calculated_at: string;
}

export function useFraudScore(sessionId: string | undefined) {
  const [fraudScore, setFraudScore] = useState<FraudScore | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!sessionId) {
      setFraudScore(null);
      setLoading(false);
      return;
    }

    let active = true;
    setLoading(true);
    setError(null);

    async function fetchFraudScore() {
      try {
        const { data, error: fetchError } = await supabase
          .from('fraud_scores')
          .select('*')
          .eq('session_id', sessionId)
          .maybeSingle();

        if (fetchError) throw fetchError;
        if (active) {
          setFraudScore(data as FraudScore | null);
        }
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to fetch fraud score');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchFraudScore();

    // Subscribe to changes on the fraud_scores table for the current session
    const channel = supabase
      .channel(`fraud-score-${sessionId}`)
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: 'fraud_scores',
          filter: `session_id=eq.${sessionId}`,
        },
        (payload) => {
          if (payload.eventType === 'INSERT' || payload.eventType === 'UPDATE') {
            setFraudScore(payload.new as FraudScore);
          } else if (payload.eventType === 'DELETE') {
            setFraudScore(null);
          }
        }
      )
      .subscribe();

    return () => {
      active = false;
      supabase.removeChannel(channel);
    };
  }, [sessionId]);

  return { fraudScore, loading, error };
}
