import { serve } from "https://deno.land/std@0.192.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.39.3";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

function detectProtocol(src_port: number, dst_port: number, hint: string = ""): string {
  if (src_port === 5060 || dst_port === 5060) return "SIP";
  if (src_port === 5061 || dst_port === 5061) return "SIP-TLS";
  if (src_port === 3478 || dst_port === 3478) return "STUN";
  if (src_port === 5349 || dst_port === 5349) return "STUN-TLS";
  
  const h = hint.toUpperCase();
  if (h.includes("SIP")) return "SIP";
  if (h.includes("RTP")) return "RTP";
  if (h.includes("STUN")) return "STUN";
  if (h.includes("WEBRTC")) return "WebRTC";
  
  return "Unknown";
}

function isPublicIP(ip: string): boolean {
  if (!ip || ip === "127.0.0.1" || ip.startsWith("10.") || ip.startsWith("192.168.")) return false;
  if (ip.match(/^172\.(1[6-9]|2[0-9]|3[0-1])\./)) return false;
  return true;
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const supabaseClient = createClient(
      Deno.env.get("SUPABASE_URL") ?? "",
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""
    );

    const body = await req.json();
    let { session_id } = body;
    const { src_ip, dst_ip, src_port, dst_port, payload_hint, call_id, payload_size, headers } = body;

    const protocol = detectProtocol(src_port, dst_port, payload_hint);

    // Create session if not provided
    if (!session_id) {
      const { data: sessionData, error: sessionError } = await supabaseClient
        .from("sessions")
        .insert({
          src_ip,
          dst_ip,
          src_port,
          dst_port,
          protocol: protocol.startsWith("SIP") ? "SIP" : protocol,
          call_id: call_id || null,
        })
        .select("id")
        .single();

      if (sessionError) throw sessionError;
      session_id = sessionData.id;
    }

    // Insert packet
    const packetData = {
      session_id,
      protocol,
      src_ip,
      dst_ip,
      src_port,
      dst_port,
      payload_size: payload_size || 0,
      raw_metadata: { headers, body: payload_hint }
    };

    const { error: packetError } = await supabaseClient
      .from("packets")
      .insert(packetData);

    if (packetError) throw packetError;

    // Async analysis
    if (protocol.startsWith("SIP")) {
      EdgeRuntime.waitUntil(
        supabaseClient.functions.invoke("analyze-sip", {
          body: { packet: packetData, session_id }
        })
      );
    }

    // Async enrichment for public IPs
    if (src_ip && isPublicIP(src_ip)) {
      EdgeRuntime.waitUntil(
        supabaseClient.functions.invoke("enrich-ip", {
          body: { ip: src_ip, session_id }
        })
      );
    }

    return new Response(JSON.stringify({ success: true, session_id, protocol }), {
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
