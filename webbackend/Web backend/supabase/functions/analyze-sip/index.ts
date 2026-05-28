import { serve } from "https://deno.land/std@0.192.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.39.3";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

const SIP_STACKS = [
  "Asterisk PBX",
  "FreeSWITCH",
  "Kamailio",
  "Twilio",
  "PJSIP",
  "OpenSIPS",
  "Linphone",
  "Zoiper"
];

function extractDomain(uri: string): string | null {
  if (!uri) return null;
  const match = uri.match(/@([\w.-]+)/);
  return match ? match[1] : null;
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

    const { packet, session_id } = await req.json();

    if (!packet || !session_id) {
      return new Response(JSON.stringify({ error: "Missing packet or session_id" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 400,
      });
    }

    const headers = packet.raw_metadata?.headers || {};
    const from_uri = headers["From"] || "";
    const to_uri = headers["To"] || "";
    const contact_uri = headers["Contact"] || "";
    const user_agent = headers["User-Agent"] || "";
    const call_id = headers["Call-ID"] || "";
    const paid_header = headers["P-Asserted-Identity"] || "";
    const sdp = packet.raw_metadata?.body || "";
    
    // Parse Via headers
    const viaString = headers["Via"] || "";
    const viaArray = viaString.split(",").map((s: string) => s.trim()).filter((s: string) => s.length > 0);
    const proxy_chain_depth = viaArray.length;

    // Detect SIP Stack
    let sip_stack = "Unknown";
    for (const stack of SIP_STACKS) {
      if (user_agent.toLowerCase().includes(stack.toLowerCase())) {
        sip_stack = stack;
        break;
      }
    }

    // Detect spoofing
    const fromDomain = extractDomain(from_uri);
    const paiDomain = extractDomain(paid_header);
    let spoofing_detected = false;
    
    if (fromDomain && paiDomain && fromDomain !== paiDomain) {
      spoofing_detected = true;
    }

    // Extract Codecs
    const codecs = [];
    if (sdp.includes("PCMU")) codecs.push("PCMU");
    if (sdp.includes("PCMA")) codecs.push("PCMA");
    if (sdp.includes("opus")) codecs.push("Opus");
    if (sdp.includes("G722")) codecs.push("G722");

    // Insert into sip_analysis
    await supabaseClient.from("sip_analysis").insert({
      session_id,
      from_uri,
      to_uri,
      via_headers: viaArray,
      contact_uri,
      user_agent,
      call_id,
      codecs,
      proxy_chain_depth,
      spoofing_detected,
      paid_header,
      sip_stack,
      raw_headers: headers
    });

    // Update sessions table
    if (fromDomain) {
      await supabaseClient.from("sessions").update({
        sip_domain: fromDomain
      }).eq("id", session_id);
    }

    // Invoke identify-provider
    EdgeRuntime.waitUntil(
      supabaseClient.functions.invoke("identify-provider", {
        body: { session_id, sip_domain: fromDomain, user_agent, src_ip: packet.src_ip }
      })
    );

    // Alert and Flags
    if (spoofing_detected) {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "SPOOFED_CALLER_ID",
        description: `Caller ID spoofing detected. From domain '${fromDomain}' does not match P-Asserted-Identity domain '${paiDomain}'.`,
        severity: "critical",
        weight: 25
      });
      
      EdgeRuntime.waitUntil(
        supabaseClient.functions.invoke("create-alert", {
          body: {
            session_id,
            alert_type: "SPOOFING",
            severity: "high",
            message: `Caller ID Spoofing detected for Call-ID ${call_id}`
          }
        })
      );
    }

    if (proxy_chain_depth > 2) {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "DEEP_PROXY_CHAIN",
        description: `Call passed through ${proxy_chain_depth} proxies, suggesting evasion.`,
        severity: "high",
        weight: 15
      });
    }

    return new Response(JSON.stringify({ success: true, sip_stack, spoofing_detected }), {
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
