import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabase';

export interface Alert {
  id: string;
  session_id: string;
  alert_type: 'FRAUD' | 'OSINT_HIT' | 'PORT_EXPOSED' | 'SPOOFING';
  severity: 'low' | 'medium' | 'high' | 'critical';
  message: string;
  metadata: Record<string, any>;
  is_read: boolean;
  created_at: string;
}

export function useAlerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function fetchInitialAlerts() {
      try {
        const { data, error: fetchError } = await supabase
          .from('alerts')
          .select('*')
          .order('created_at', { ascending: false })
          .limit(50);

        if (fetchError) throw fetchError;
        if (active) {
          setAlerts((data as Alert[]) || []);
        }
      } catch (err: any) {
        if (active) {
          setError(err.message || 'Failed to fetch alerts');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchInitialAlerts();

    const channel = supabase
      .channel(`live-alerts-${Math.random()}`)
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: 'alerts',
        },
        (payload) => {
          if (payload.eventType === 'INSERT') {
            const newAlert = payload.new as Alert;
            setAlerts((prev) => {
              if (prev.some((a) => a.id === newAlert.id)) return prev;
              return [newAlert, ...prev].slice(0, 50);
            });
          } else if (payload.eventType === 'UPDATE') {
            const updatedAlert = payload.new as Alert;
            setAlerts((prev) =>
              prev.map((a) => (a.id === updatedAlert.id ? updatedAlert : a))
            );
          } else if (payload.eventType === 'DELETE') {
            const deletedId = (payload.old as { id: string }).id;
            setAlerts((prev) => prev.filter((a) => a.id !== deletedId));
          }
        }
      )
      .subscribe();

    return () => {
      active = false;
      supabase.removeChannel(channel);
    };
  }, []);

  const markAsRead = async (alertId: string) => {
    try {
      const { error: updateError } = await supabase
        .from('alerts')
        // @ts-expect-error Supabase types infer never here
        .update({ is_read: true } as any)
        .eq('id', alertId);

      if (updateError) throw updateError;
      
      setAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, is_read: true } : a))
      );
    } catch (err) {
      console.error('Failed to mark alert as read', err);
    }
  };

  const markAllAsRead = async () => {
    try {
      const unreadAlertIds = alerts.filter((a) => !a.is_read).map((a) => a.id);
      if (unreadAlertIds.length === 0) return;

      const { error: updateError } = await supabase
        .from('alerts')
        // @ts-expect-error Supabase types infer never here
        .update({ is_read: true } as any)
        .in('id', unreadAlertIds);

      if (updateError) throw updateError;

      setAlerts((prev) => prev.map((a) => ({ ...a, is_read: true })));
    } catch (err) {
      console.error('Failed to mark all alerts as read', err);
    }
  };

  return { alerts, loading, error, markAsRead, markAllAsRead };
}
