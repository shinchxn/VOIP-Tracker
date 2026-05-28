// @ts-nocheck
import { serve } from "https://deno.land/std@0.192.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.39.3";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

const PROVIDER_DB = [
  { name: "Twilio", type: "enterprise", domains: ["twilio.com", "sip.twilio.com"], asns: ["AS54220"], number_type: "voip" },
  { name: "TextNow", type: "disposable", domains: ["sip.textnow.me"], asns: ["AS396507"], number_type: "voip" },
  { name: "Google Voice", type: "consumer", domains: ["voice.google.com"], asns: ["AS15169"], number_type: "voip" },
  { name: "Vonage", type: "enterprise", domains: ["nexmo.com", "vonage.com"], asns: ["AS19905"], number_type: "voip" },
  { name: "Bandwidth", type: "enterprise", domains: ["bandwidth.com"], asns: ["AS13649"], number_type: "voip" },
  { name: "Hushed", type: "disposable", domains: [], asns: ["AS16509"], number_type: "voip" },
  { name: "Sideline", type: "disposable", domains: [], asns: ["AS14618"], number_type: "voip" },
  { name: "Pinger", type: "disposable", domains: ["pinger.com", "textfree.us"], asns: [], number_type: "voip" },
  { name: "OpenPhone", type: "consumer", domains: ["openphone.com"], asns: [], number_type: "voip" }
];

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const supabaseClient = createClient(
      Deno.env.get("SUPABASE_URL") ?? "",
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""
    );

    const { session_id, sip_domain, user_agent, src_ip } = await req.json();

    if (!session_id) {
      return new Response(JSON.stringify({ error: "Missing session_id" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 400,
      });
    }

    let asn = null;
    if (src_ip) {
      const { data: infra } = await supabaseClient
        .from("infrastructure")
        .select("asn")
        .eq("ip", src_ip)
        .single();
      
      if (infra) asn = infra.asn;
    }

    let identifiedProvider = "Unknown";
    let providerType = "unknown";
    let confidencePct = 0;
    let fingerprintMethod = null;
    let numberType = "unknown";

    // 1. User-Agent pattern match (95% confidence)
    if (user_agent) {
      const uaLower = user_agent.toLowerCase();
      for (const p of PROVIDER_DB) {
        if (uaLower.includes(p.name.toLowerCase())) {
          identifiedProvider = p.name;
          providerType = p.type;
          confidencePct = 95;
          fingerprintMethod = "user_agent";
          numberType = p.number_type;
          break;
        }
      }
    }

    // 2. SIP domain match (90% confidence)
    if (confidencePct === 0 && sip_domain) {
      const domainLower = sip_domain.toLowerCase();
      for (const p of PROVIDER_DB) {
        if (p.domains.some(d => domainLower.includes(d))) {
          identifiedProvider = p.name;
          providerType = p.type;
          confidencePct = 90;
          fingerprintMethod = "sip_domain";
          numberType = p.number_type;
          break;
        }
      }
    }

    // 3. ASN match (80% confidence)
    if (confidencePct === 0 && asn) {
      for (const p of PROVIDER_DB) {
        if (p.asns.includes(asn)) {
          identifiedProvider = p.name;
          providerType = p.type;
          confidencePct = 80;
          fingerprintMethod = "asn";
          numberType = p.number_type;
          break;
        }
      }
    }

    // Insert result into provider_identification
    await supabaseClient.from("provider_identification").insert({
      session_id,
      identified_provider: identifiedProvider,
      provider_type: providerType,
      confidence_pct: confidencePct,
      fingerprint_method: fingerprintMethod,
      number_type: numberType
    });

    // Update sessions table
    await supabaseClient.from("sessions").update({
      provider: identifiedProvider,
      provider_confidence: confidencePct,
      platform_type: providerType !== "unknown" ? providerType : null
    }).eq("id", session_id);

    // If disposable, insert behavioral flag
    if (providerType === "disposable") {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "DISPOSABLE_VOIP_PLATFORM",
        description: `Call originated from known disposable VoIP provider: ${identifiedProvider}`,
        severity: "high",
        weight: 25
      });
    }

    // Invoke calculate-fraud-score
    supabaseClient.functions.invoke("calculate-fraud-score", {
      body: { session_id }
    }).catch(err => console.error(err));

    return new Response(JSON.stringify({ 
      success: true, 
      provider: identifiedProvider,
      type: providerType,
      confidence: confidencePct
    }), {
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
