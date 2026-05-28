import { serve } from "https://deno.land/std@0.192.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.39.3";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

const PORT_RISK_MAP: Record<number, { service: string, risk: string }> = {
  5060: { service: "SIP Unencrypted", risk: "HIGH" },
  5061: { service: "SIP over TLS", risk: "LOW" },
  3478: { service: "STUN/TURN", risk: "MEDIUM" },
  5349: { service: "STUN/TURN TLS", risk: "LOW" },
  8080: { service: "Admin Panel", risk: "CRITICAL" },
  8443: { service: "Secure Admin", risk: "MEDIUM" },
  4569: { service: "IAX2 Asterisk", risk: "HIGH" },
  2000: { service: "SCCP Cisco", risk: "MEDIUM" },
  8888: { service: "WebRTC Signaling", risk: "MEDIUM" },
  22: { service: "SSH", risk: "HIGH" },
  23: { service: "Telnet", risk: "CRITICAL" },
};

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const supabaseClient = createClient(
      Deno.env.get("SUPABASE_URL") ?? "",
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""
    );

    const { ip, session_id, shodan_data } = await req.json();

    if (!ip || !session_id || !shodan_data) {
      return new Response(JSON.stringify({ error: "Missing required fields" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 400,
      });
    }

    const openPorts = shodan_data.ports || [];
    const enrichedPorts: any[] = [];
    const riskPorts: string[] = [];
    
    let adminExposed = false;
    let sipUnencrypted = false;
    let stunExposed = false;
    
    let maxRiskLevel = "LOW";
    const riskRank = { "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4 };

    for (const port of openPorts) {
      const mapping = PORT_RISK_MAP[port] || { service: `Unknown (${port})`, risk: "LOW" };
      enrichedPorts.push({ port, ...mapping });
      
      if (mapping.risk !== "LOW") riskPorts.push(port.toString());
      
      if (port === 8080) adminExposed = true;
      if (port === 5060) sipUnencrypted = true;
      if (port === 3478) stunExposed = true;
      
      if (riskRank[mapping.risk as keyof typeof riskRank] > riskRank[maxRiskLevel as keyof typeof riskRank]) {
        maxRiskLevel = mapping.risk;
      }
    }

    // Insert into port_scan_results
    const { error: insertError } = await supabaseClient.from("port_scan_results").insert({
      ip,
      session_id,
      open_ports: enrichedPorts,
      risk_ports: riskPorts,
      admin_exposed: adminExposed,
      sip_unencrypted: sipUnencrypted,
      stun_exposed: stunExposed,
      total_open_ports: openPorts.length,
      risk_level: maxRiskLevel,
    });

    if (insertError) throw insertError;

    // Trigger behavioral flags
    if (adminExposed) {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "ADMIN_PORT_EXPOSED",
        description: "Admin panel port 8080 is exposed to the public internet.",
        severity: "critical",
        weight: 10
      });
    }

    if (sipUnencrypted) {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "SIP_UNENCRYPTED_EXPOSED",
        description: "Unencrypted SIP port 5060 is exposed.",
        severity: "high",
        weight: 10
      });
      
      // Invoke create-alert for unencrypted SIP
      supabaseClient.functions.invoke("create-alert", {
        body: {
          session_id,
          alert_type: "PORT_EXPOSED",
          severity: "high",
          message: `Unencrypted SIP port 5060 exposed for IP ${ip}`
        }
      }).catch(err => console.error(err));
    }

    // Re-calculate fraud score since we might have added flags
    if (adminExposed || sipUnencrypted) {
      supabaseClient.functions.invoke("calculate-fraud-score", {
        body: { session_id }
      }).catch(err => console.error(err));
    }

    return new Response(JSON.stringify({ success: true, risk_level: maxRiskLevel }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      status: 200,
    });
  } catch (error) {
    return new Response(JSON.stringify({ error: error.message }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      status: 500,
    });
  }
});
