// @ts-nocheck
import { serve } from "https://deno.land/std@0.192.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.39.3";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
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

    const { session_id, analyst_notes } = await req.json();

    if (!session_id) {
      return new Response(JSON.stringify({ error: "Missing session_id" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 400,
      });
    }

    // Set up parallel promises for all 12 tables
    const sessionPromise = supabaseClient
      .from("sessions")
      .select("*")
      .eq("id", session_id)
      .single();

    const packetsPromise = supabaseClient
      .from("packets")
      .select("*")
      .eq("session_id", session_id);

    const sipPromise = supabaseClient
      .from("sip_analysis")
      .select("*")
      .eq("session_id", session_id)
      .maybeSingle();

    const rtpPromise = supabaseClient
      .from("rtp_statistics")
      .select("*")
      .eq("session_id", session_id);

    const portScanPromise = supabaseClient
      .from("port_scan_results")
      .select("*")
      .eq("session_id", session_id)
      .maybeSingle();

    const flagsPromise = supabaseClient
      .from("behavioral_flags")
      .select("*")
      .eq("session_id", session_id);

    const scorePromise = supabaseClient
      .from("fraud_scores")
      .select("*")
      .eq("session_id", session_id)
      .maybeSingle();

    const providerPromise = supabaseClient
      .from("provider_identification")
      .select("*")
      .eq("session_id", session_id)
      .maybeSingle();

    const alertsPromise = supabaseClient
      .from("alerts")
      .select("*")
      .eq("session_id", session_id);

    const reportsPromise = supabaseClient
      .from("reports")
      .select("*")
      .eq("session_id", session_id);

    // Infrastructure and OSINT rely on the src_ip from the session
    const infraPromise = sessionPromise.then(async ({ data: session }) => {
      if (!session?.src_ip) return { data: null, error: null };
      return supabaseClient
        .from("infrastructure")
        .select("*")
        .eq("ip", session.src_ip)
        .maybeSingle();
    });

    const osintPromise = sessionPromise.then(async ({ data: session }) => {
      if (!session?.src_ip) return { data: null, error: null };
      return supabaseClient
        .from("osint_results")
        .select("*")
        .eq("target", session.src_ip)
        .maybeSingle();
    });

    // Execute all 12 queries in parallel using Promise.all
    const [
      sessionRes,
      packetsRes,
      sipRes,
      rtpRes,
      portScanRes,
      flagsRes,
      scoreRes,
      providerRes,
      alertsRes,
      reportsRes,
      infraRes,
      osintRes
    ] = await Promise.all([
      sessionPromise,
      packetsPromise,
      sipPromise,
      rtpPromise,
      portScanPromise,
      flagsPromise,
      scorePromise,
      providerPromise,
      alertsPromise,
      reportsPromise,
      infraPromise,
      osintPromise
    ]);

    if (sessionRes.error || !sessionRes.data) {
      throw new Error(`Session not found: ${sessionRes.error?.message || "No data"}`);
    }

    const session = sessionRes.data;
    const packets = packetsRes.data || [];
    const sip = sipRes.data || null;
    const rtp = rtpRes.data || [];
    const portScan = portScanRes.data || null;
    const flags = flagsRes.data || [];
    const score = scoreRes.data || null;
    const providerId = providerRes.data || null;
    const alerts = alertsRes.data || [];
    const previousReports = reportsRes.data || [];
    const infrastructure = infraRes.data || null;
    const osint = osintRes.data || null;

    // Generate random uppercase alphanumeric case ID, e.g. CASE-ABC123
    const randomSuffix = Math.random().toString(36).substring(2, 8).toUpperCase();
    const caseId = `CASE-${randomSuffix}`;
    const generationTime = new Date().toISOString();

    // Map findings
    const findings = flags.map((f) => f.description || f.flag_type);

    // Fraud score
    const totalScore = score?.total_score ?? session.risk_score ?? 0;
    const riskLevel = score?.risk_level ?? session.risk_level ?? "LOW";

    // Recommendations
    const recommendation = totalScore >= 61
      ? "IMMEDIATE INVESTIGATION REQUIRED: The identified fraud score and risk level exceed acceptable thresholds. Suspend/flag infrastructure immediately and initiate legal query."
      : "MONITOR AND LOG: Low risk profile. Continue logging session metrics in regular intervals.";

    // Assemble report structure
    const reportObj = {
      case_id: caseId,
      generated_at: generationTime,
      executive_summary: {
        risk_level: riskLevel,
        fraud_score: totalScore,
        provider: session.provider || providerId?.identified_provider || "Unknown",
        provider_type: session.platform_type || providerId?.provider_type || "unknown",
        key_findings: findings,
        recommendation: recommendation
      },
      call_intelligence: {
        session_id: session.id,
        src_ip: session.src_ip || "Unknown",
        dst_ip: session.dst_ip || "Unknown",
        src_port: session.src_port || 0,
        dst_port: session.dst_port || 0,
        sip_domain: session.sip_domain || "Unknown",
        protocol: session.protocol || "Unknown",
        status: session.status || "Unknown",
        duration_sec: session.duration_sec || 0,
        created_at: session.created_at
      },
      sip_analysis: sip,
      rtp_statistics: rtp,
      infrastructure_analysis: infrastructure,
      osint_findings: osint,
      port_exposure: portScan,
      provider_intelligence: providerId ? {
        provider_name: providerId.identified_provider,
        provider_type: providerId.provider_type,
        confidence_pct: providerId.confidence_pct,
        fingerprint_method: providerId.fingerprint_method,
        number_type: providerId.number_type,
        identified_at: providerId.identified_at
      } : null,
      behavioural_analysis: {
        flags: flags.map((f) => ({
          flag_type: f.flag_type,
          description: f.description,
          severity: f.severity,
          weight: f.weight,
          detected_at: f.detected_at
        })),
        total_flag_count: flags.length,
        fraud_score: totalScore,
        risk_level: riskLevel,
        score_breakdown: score?.score_breakdown || {}
      },
      evidence_chain: {
        session_id: session.id,
        report_timestamp: generationTime,
        analyst_notes: analyst_notes || "No analyst notes provided.",
        data_sources: [
          "Supabase Realtime PostgreSQL DB",
          "AbuseIPDB IP Reputation check API",
          "Shodan Host Open Port scanner",
          "CrowdSec Threat Intelligence API",
          "MISP Threat Intelligence API",
          "SpiderFoot OSINT Scanner",
          "Google Programmable Search Engine",
          "Censys SSL/TLS Certificates Search",
          "NumVerify Carrier Database"
        ]
      }
    };

    // Upload to investigation-reports storage bucket
    const fileName = `${session_id}/report_${randomSuffix}.json`;
    const serializedReport = JSON.stringify(reportObj, null, 2);

    const { error: uploadError } = await supabaseClient.storage
      .from("investigation-reports")
      .upload(fileName, serializedReport, {
        contentType: "application/json",
        upsert: true
      });

    if (uploadError) {
      throw new Error(`Failed to upload report to storage: ${uploadError.message}`);
    }

    // Retrieve public URL
    const { data: publicUrlData } = supabaseClient.storage
      .from("investigation-reports")
      .getPublicUrl(fileName);

    const jsonUrl = publicUrlData?.publicUrl || "";

    // Save report in reports table
    const { data: insertedReport, error: insertError } = await supabaseClient
      .from("reports")
      .insert({
        case_id: caseId,
        session_id: session_id,
        analyst_notes: analyst_notes || "",
        report_data: reportObj,
        json_url: jsonUrl,
        pdf_url: null // Placeholder for PDF
      })
      .select("*")
      .single();

    if (insertError) {
      throw new Error(`Failed to insert report into database: ${insertError.message}`);
    }

    return new Response(JSON.stringify({ success: true, case_id: caseId, json_url: jsonUrl }), {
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
