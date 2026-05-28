// @ts-nocheck
import { serve } from "https://deno.land/std@0.192.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.39.3";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

// ─── STATIC WEIGHT TABLE ────────────────────────────────────────────────────
// All weights for behavioral flag types used across the platform.
// Self-hosted threat intel weights are included alongside existing flags.
const FLAG_WEIGHTS: Record<string, number> = {
  // Original existing flags
  DISPOSABLE_VOIP_PLATFORM: 25,
  VPS_HOSTED_SIP: 20,
  SPOOFED_CALLER_ID: 25,
  DEEP_PROXY_CHAIN: 15,
  SIP_UNENCRYPTED_EXPOSED: 10,
  KNOWN_BAD_ASN: 15,
  FRESH_DOMAIN: 20,
  ABUSEIPDB_REPORTED: 20,
  ROBOCALL_TIMING: 30,
  GEOGRAPHIC_IMPOSSIBILITY: 20,
  BURST_RTP_ANOMALY: 15,
  ADMIN_PORT_EXPOSED: 10,
  IAX2_EXPOSED: 10,
  TELNET_EXPOSED: 15,
  // Self-hosted threat intel flags
  CROWDSEC_MALICIOUS: 30,
  MISP_IOC_MATCH: 35,
  SPIDERFOOT_MALICIOUS: 20,
  COMBINED_MALICIOUS: 40,
  SELF_HOSTED_RISK_PORT: 15,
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

    const { session_id } = await req.json();

    if (!session_id) {
      return new Response(JSON.stringify({ error: "Missing session_id" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 400,
      });
    }

    // ── Get the session to find the source IP ───────────────────────────
    const { data: sessionData, error: sessionFetchError } = await supabaseClient
      .from("sessions")
      .select("src_ip")
      .eq("id", session_id)
      .single();

    if (sessionFetchError) {
      console.error("Error fetching session:", sessionFetchError);
    }

    const sourceIp = sessionData?.src_ip || "";

    // ── Query OSINT results for self-hosted enrichment data ─────────────
    let osintData: any = null;
    if (sourceIp) {
      const { data: osintResult } = await supabaseClient
        .from("osint_results")
        .select(
          "crowdsec_classification, crowdsec_data, " +
          "misp_classification, misp_data, " +
          "spiderfoot_classification, spiderfoot_data, " +
          "combined_classification, " +
          "self_hosted_risk_ports, self_hosted_open_ports"
        )
        .eq("target", sourceIp)
        .single();

      osintData = osintResult;
    }

    // ── Generate self-hosted flags from OSINT data if not already set ───
    if (osintData) {
      // Check if flags already exist for this session
      const { data: existingFlags } = await supabaseClient
        .from("behavioral_flags")
        .select("flag_type")
        .eq("session_id", session_id);

      const existingFlagTypes = new Set(
        (existingFlags || []).map((f: any) => f.flag_type)
      );

      // CrowdSec — malicious active ban decision
      if (osintData.crowdsec_classification === "malicious" && !existingFlagTypes.has("CROWDSEC_MALICIOUS")) {
        const decisions = osintData.crowdsec_data || [];
        const decisionTypes = Array.from(new Set(decisions.map((d: any) => d.type || "unknown")));
        await supabaseClient.from("behavioral_flags").insert({
          session_id,
          flag_type: "CROWDSEC_MALICIOUS",
          description: `IP ${sourceIp} is flagged malicious by CrowdSec with active ban decisions. Types: ${decisionTypes.join(", ")}`,
          severity: "critical",
          weight: 30,
        });
      }

      // MISP — active threat event match (IOC Match)
      if (osintData.misp_classification === "malicious" && !existingFlagTypes.has("MISP_IOC_MATCH")) {
        const attributes = osintData.misp_data || [];
        const eventIds = Array.from(new Set(attributes.map((a: any) => a.event_id).filter(Boolean)));
        await supabaseClient.from("behavioral_flags").insert({
          session_id,
          flag_type: "MISP_IOC_MATCH",
          description: `IP ${sourceIp} has active IOC match in MISP with ${eventIds.length} event(s).`,
          severity: "critical",
          weight: 35,
        });
      }

      // SpiderFoot — malicious high threat indicators
      if (osintData.spiderfoot_classification === "malicious" && !existingFlagTypes.has("SPIDERFOOT_MALICIOUS")) {
        const findings = osintData.spiderfoot_data || [];
        await supabaseClient.from("behavioral_flags").insert({
          session_id,
          flag_type: "SPIDERFOOT_MALICIOUS",
          description: `SpiderFoot scan returned high threat indicators (${findings.length} hits) for IP ${sourceIp}`,
          severity: "high",
          weight: 20,
        });
      }

      // Combined — overall malicious classification
      if (osintData.combined_classification === "malicious" && !existingFlagTypes.has("COMBINED_MALICIOUS")) {
        await supabaseClient.from("behavioral_flags").insert({
          session_id,
          flag_type: "COMBINED_MALICIOUS",
          description: `IP ${sourceIp} is classified as overall malicious across self-hosted threat intelligence tools.`,
          severity: "critical",
          weight: 40,
        });
      }

      // Self-hosted port scan — high-risk ports detected
      if (
        osintData.self_hosted_risk_ports &&
        osintData.self_hosted_risk_ports.length > 0 &&
        !existingFlagTypes.has("SELF_HOSTED_RISK_PORT")
      ) {
        await supabaseClient.from("behavioral_flags").insert({
          session_id,
          flag_type: "SELF_HOSTED_RISK_PORT",
          description: `High-risk ports detected on IP ${sourceIp}: ${osintData.self_hosted_risk_ports.join(", ")}`,
          severity: "high",
          weight: 15,
        });
      }
    }

    // ── Fetch all flags for the session (including newly inserted ones) ─
    const { data: flags, error: flagsError } = await supabaseClient
      .from("behavioral_flags")
      .select("*")
      .eq("session_id", session_id);

    if (flagsError) throw flagsError;

    let totalScore = 0;
    const scoreBreakdown: Record<string, number> = {};
    const flagsTriggered: string[] = [];

    (flags || []).forEach((flag: any) => {
      const type = flag.flag_type;
      const weight = flag.weight || FLAG_WEIGHTS[type] || 0;

      // Ensure we don't count the same flag type multiple times
      if (!scoreBreakdown[type]) {
        totalScore += weight;
        scoreBreakdown[type] = weight;
        flagsTriggered.push(type);
      }
    });

    const cappedScore = Math.min(totalScore, 100);

    let riskLevel = "LOW";
    if (cappedScore >= 81) riskLevel = "CRITICAL";
    else if (cappedScore >= 61) riskLevel = "HIGH";
    else if (cappedScore >= 31) riskLevel = "MODERATE";

    // ── Upsert into fraud_scores ────────────────────────────────────────
    const { error: upsertError } = await supabaseClient
      .from("fraud_scores")
      .upsert(
        {
          session_id,
          total_score: cappedScore,
          risk_level: riskLevel,
          score_breakdown: scoreBreakdown,
          flags_triggered: flagsTriggered,
        },
        { onConflict: "session_id" }
      );

    if (upsertError) throw upsertError;

    // ── Update sessions table ───────────────────────────────────────────
    const { error: sessionUpdateError } = await supabaseClient
      .from("sessions")
      .update({ risk_score: cappedScore, risk_level: riskLevel })
      .eq("id", session_id);

    if (sessionUpdateError) throw sessionUpdateError;

    // ── If score >= 61, create alert ────────────────────────────────────
    if (cappedScore >= 61) {
      supabaseClient.functions
        .invoke("create-alert", {
          body: {
            session_id,
            alert_type: "FRAUD",
            severity: riskLevel.toLowerCase(),
            message: `High fraud score detected: ${cappedScore}/100`,
            metadata: { cappedScore, flagsTriggered },
          },
        })
        .catch((err: any) => console.error("Error invoking create-alert:", err));
    }

    return new Response(
      JSON.stringify({
        success: true,
        score: cappedScore,
        risk_level: riskLevel,
        breakdown: scoreBreakdown,
      }),
      {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 200,
      }
    );
  } catch (error: any) {
    return new Response(JSON.stringify({ error: error.message }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      status: 500,
    });
  }
});
