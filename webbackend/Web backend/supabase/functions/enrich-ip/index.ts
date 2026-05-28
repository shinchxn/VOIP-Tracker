// @ts-nocheck
import { serve } from "https://deno.land/std@0.208.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.38.4";
/// <reference lib="deno.window" />
/// <reference lib="deno.ns" />

declare const Deno: any;
declare const EdgeRuntime: any;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

// ─── HIGH RISK PORTS (VoIP + Infrastructure) ────────────────────────────────
const HIGH_RISK_PORTS = [5060, 8080, 23, 4569, 22];

// ─── SELF-HOSTED SERVICE BASE URLS ──────────────────────────────────────────
const CROWDSEC_URL = "http://crowdsec:8080";
const SPIDERFOOT_URL = "http://spiderfoot:5001";
const MISP_URL = "http://misp:80";

function isPrivateIP(ip: string): boolean {
  if (ip === "127.0.0.1") return true;
  if (ip.startsWith("10.")) return true;
  if (ip.startsWith("192.168.")) return true;
  if (ip.match(/^172\.(1[6-9]|2[0-9]|3[0-1])\./)) return true;
  return false;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ─── CROWDSEC ENRICHMENT ────────────────────────────────────────────────────
// Queries the CrowdSec Local API for active ban decisions on the target IP.
// Uses the locally generated bouncer key — no external API key.
async function checkCrowdSec(ip: string): Promise<{
  classification: "malicious" | "benign";
  ban_count: number;
  decision_types: string[];
  raw_decisions: any[];
}> {
  const bouncerKey = Deno.env.get("CROWDSEC_BOUNCER_KEY") ?? "";

  try {
    const response = await fetch(`${CROWDSEC_URL}/v1/decisions?ip=${encodeURIComponent(ip)}`, {
      method: "GET",
      headers: {
        "X-Api-Key": bouncerKey,
        "Accept": "application/json",
      },
    });

    if (response.status === 404 || response.status === 403) {
      return {
        classification: "benign",
        ban_count: 0,
        decision_types: [],
        raw_decisions: [],
      };
    }

    if (!response.ok) {
      console.error(`CrowdSec returned status ${response.status}`);
      return {
        classification: "benign",
        ban_count: 0,
        decision_types: [],
        raw_decisions: [],
      };
    }

    const data = await response.json();

    if (!data || !Array.isArray(data) || data.length === 0) {
      return {
        classification: "benign",
        ban_count: 0,
        decision_types: [],
        raw_decisions: [],
      };
    }

    const decisionTypes: string[] = [];
    for (const decision of data) {
      const dtype = decision.type || "unknown";
      if (!decisionTypes.includes(dtype)) {
        decisionTypes.push(dtype);
      }
    }

    return {
      classification: "malicious",
      ban_count: data.length,
      decision_types: decisionTypes,
      raw_decisions: data,
    };
  } catch (err) {
    console.error("CrowdSec connection error:", err);
    return {
      classification: "benign",
      ban_count: 0,
      decision_types: [],
      raw_decisions: [],
    };
  }
}

// ─── SPIDERFOOT ENRICHMENT ──────────────────────────────────────────────────
// Starts an OSINT scan on SpiderFoot, waits 45 seconds for it to gather
// results, then fetches all scan events.
async function scanSpiderFoot(ip: string): Promise<{
  classification: "malicious" | "benign" | "unknown";
  scan_id: string;
  results: any[];
  hit_count: number;
  top_findings: any[];
}> {
  try {
    // Start a new scan
    const formData = new URLSearchParams();
    formData.set("scanname", `voip-scan-${ip}`);
    formData.set("scantarget", ip);
    formData.set("usecase", "investigate");
    formData.set("modulelist", "");
    formData.set("typelist", "");

    const startResponse = await fetch(`${SPIDERFOOT_URL}/startscan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: formData.toString(),
    });

    if (!startResponse.ok) {
      const errText = await startResponse.text();
      console.error(`SpiderFoot startscan failed: ${startResponse.status} — ${errText}`);
      return {
        classification: "unknown",
        scan_id: "",
        results: [],
        hit_count: 0,
        top_findings: [],
      };
    }

    let scanId = "";
    try {
      const startData = await startResponse.json();
      scanId = startData.id || startData.scanId || "";
    } catch {
      // SpiderFoot may redirect to the scan page — extract ID from URL
      const location = startResponse.headers.get("location") || startResponse.url || "";
      const idMatch = location.match(/scaninfo\?id=([a-f0-9]+)/i);
      if (idMatch) {
        scanId = idMatch[1];
      }
    }

    if (!scanId) {
      console.error("SpiderFoot: could not extract scan ID");
      return {
        classification: "unknown",
        scan_id: "",
        results: [],
        hit_count: 0,
        top_findings: [],
      };
    }

    // Wait 45 seconds for the scan to gather initial results
    await sleep(45000);

    // Fetch scan event results
    const resultsForm = new URLSearchParams();
    resultsForm.set("id", scanId);
    resultsForm.set("eventType", "ALL");

    const resultsResponse = await fetch(`${SPIDERFOOT_URL}/scaneventresults`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: resultsForm.toString(),
    });

    if (!resultsResponse.ok) {
      console.error(`SpiderFoot scaneventresults failed: ${resultsResponse.status}`);
      return {
        classification: "unknown",
        scan_id: scanId,
        results: [],
        hit_count: 0,
        top_findings: [],
      };
    }

    let results: any[] = [];
    try {
      results = await resultsResponse.json();
      if (!Array.isArray(results)) {
        results = [];
      }
    } catch {
      results = [];
    }

    const hitCount = results.length;
    let classification: "malicious" | "benign" | "unknown" = "unknown";
    if (hitCount > 10) {
      classification = "malicious";
    } else if (hitCount === 0) {
      classification = "benign";
    }

    return {
      classification,
      scan_id: scanId,
      results: results,
      hit_count: hitCount,
      top_findings: results.slice(0, 10),
    };
  } catch (err) {
    console.error("SpiderFoot connection error:", err);
    return {
      classification: "unknown",
      scan_id: "",
      results: [],
      hit_count: 0,
      top_findings: [],
    };
  }
}

// ─── MISP ENRICHMENT ────────────────────────────────────────────────────────
// Searches the self-hosted MISP instance for IOCs matching the target IP.
// Uses the admin automation key — no external account.
async function checkMISP(ip: string): Promise<{
  classification: "malicious" | "benign";
  event_count: number;
  threat_tags: string[];
  raw: any[];
}> {
  const mispKey = Deno.env.get("MISP_ADMIN_KEY") ?? "";

  try {
    const response = await fetch(`${MISP_URL}/attributes/restSearch`, {
      method: "POST",
      headers: {
        "Authorization": mispKey,
        "Content-Type": "application/json",
        "Accept": "application/json",
      },
      body: JSON.stringify({
        returnFormat: "json",
        type: ["ip-src", "ip-dst"],
        value: ip,
        last: "30d",
      }),
    });

    if (!response.ok) {
      console.error(`MISP restSearch failed: ${response.status}`);
      return {
        classification: "benign",
        event_count: 0,
        threat_tags: [],
        raw: [],
      };
    }

    const data = await response.json();
    const attributes: any[] = data?.response?.Attribute || [];

    if (attributes.length === 0) {
      return {
        classification: "benign",
        event_count: 0,
        threat_tags: [],
        raw: [],
      };
    }

    // Extract unique event IDs for event count
    const eventIds = new Set<string>();
    const tagNames = new Set<string>();

    for (const attr of attributes) {
      if (attr.event_id) {
        eventIds.add(attr.event_id);
      }
      if (attr.Tag && Array.isArray(attr.Tag)) {
        for (const tag of attr.Tag) {
          if (tag.name) {
            tagNames.add(tag.name);
          }
        }
      }
      if (attr.Event && attr.Event.Tag && Array.isArray(attr.Event.Tag)) {
        for (const tag of attr.Event.Tag) {
          if (tag.name) {
            tagNames.add(tag.name);
          }
        }
      }
    }

    return {
      classification: "malicious",
      event_count: eventIds.size,
      threat_tags: Array.from(tagNames),
      raw: attributes,
    };
  } catch (err) {
    console.error("MISP connection error:", err);
    return {
      classification: "benign",
      event_count: 0,
      threat_tags: [],
      raw: [],
    };
  }
}

// ─── SELF-HOSTED PORT SCANNER ───────────────────────────────────────────────
// Uses SpiderFoot scan results to extract port data. Filters for OPEN_PORT
// and TCP_PORT_OPEN event types. No external Shodan API needed.
async function enrichPortScan(ip: string, spiderfootResults: any[]): Promise<{
  open_ports: number[];
  services: string[];
  risk_ports: number[];
}> {
  const openPortsSet = new Set<number>();
  const servicesSet = new Set<string>();

  // Extract port data from SpiderFoot results
  for (const result of spiderfootResults) {
    const eventType = (result[4] || result.type || result.eventType || "").toString();
    const eventData = (result[1] || result.data || result.eventData || "").toString();

    if (
      eventType === "OPEN_PORT" ||
      eventType === "TCP_PORT_OPEN" ||
      eventType === "OPEN_TCP_PORT" ||
      eventType === "IP_PORT_OPEN"
    ) {
      // Parse port from data — formats like "192.168.1.1:5060" or just "5060"
      const portMatch = eventData.match(/:(\d+)$/);
      if (portMatch) {
        openPortsSet.add(parseInt(portMatch[1], 10));
      } else {
        const directPort = parseInt(eventData, 10);
        if (!isNaN(directPort) && directPort > 0 && directPort <= 65535) {
          openPortsSet.add(directPort);
        }
      }
    }

    // Extract service banners
    if (
      eventType === "TCP_PORT_OPEN_BANNER" ||
      eventType === "WEBSERVER_BANNER" ||
      eventType === "SOFTWARE_USED"
    ) {
      if (eventData.trim()) {
        servicesSet.add(eventData.trim().substring(0, 100));
      }
    }
  }

  const openPorts = Array.from(openPortsSet).sort((a, b) => a - b);
  const services = Array.from(servicesSet);
  const riskPorts = openPorts.filter((port) => HIGH_RISK_PORTS.includes(port));

  return {
    open_ports: openPorts,
    services: services,
    risk_ports: riskPorts,
  };
}

// ─── MAIN HANDLER ───────────────────────────────────────────────────────────
serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const supabaseClient = createClient(
      Deno.env.get("SUPABASE_URL") ?? "",
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""
    );

    const { ip, session_id } = await req.json();

    if (!ip || !session_id) {
      return new Response(JSON.stringify({ error: "Missing ip or session_id" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 400,
      });
    }

    if (isPrivateIP(ip)) {
      return new Response(JSON.stringify({ success: true, message: "Private IP skipped" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 200,
      });
    }

    // ── Check cache (24 hours) ──────────────────────────────────────────
    const { data: cached } = await supabaseClient
      .from("osint_results")
      .select("fetched_at, combined_classification")
      .eq("target", ip)
      .single();

    if (cached && cached.fetched_at) {
      const fetchedTime = new Date(cached.fetched_at).getTime();
      const now = new Date().getTime();
      if (now - fetchedTime < 24 * 60 * 60 * 1000) {
        // Run calculate-fraud-score to ensure scoring is updated if needed
        EdgeRuntime.waitUntil(
          supabaseClient.functions.invoke("calculate-fraud-score", {
            body: { session_id },
          })
        );

        return new Response(JSON.stringify({ success: true, message: "Used cached data" }), {
          headers: { ...corsHeaders, "Content-Type": "application/json" },
          status: 200,
        });
      }
    }

    // ── Run all enrichment functions in parallel ────────────────────────
    const [crowdsecResult, spiderfootResult, mispResult] = await Promise.allSettled([
      checkCrowdSec(ip),
      scanSpiderFoot(ip),
      checkMISP(ip),
    ]);

    // Extract settled values with safe defaults
    const crowdsec = crowdsecResult.status === "fulfilled"
      ? crowdsecResult.value
      : { classification: "benign", ban_count: 0, decision_types: [], raw_decisions: [] };

    const spiderfoot = spiderfootResult.status === "fulfilled"
      ? spiderfootResult.value
      : { classification: "unknown", scan_id: "", results: [], hit_count: 0, top_findings: [] };

    const misp = mispResult.status === "fulfilled"
      ? mispResult.value
      : { classification: "benign", event_count: 0, threat_tags: [], raw: [] };

    // Log any rejections
    if (crowdsecResult.status === "rejected") {
      console.error("CrowdSec enrichment failed:", crowdsecResult.reason);
    }
    if (spiderfootResult.status === "rejected") {
      console.error("SpiderFoot enrichment failed:", spiderfootResult.reason);
    }
    if (mispResult.status === "rejected") {
      console.error("MISP enrichment failed:", mispResult.reason);
    }

    // ── Combined Classification Logic ───────────────────────────────────
    // overall classification is the worst result (if any is malicious -> malicious; if all are benign -> benign; otherwise unknown)
    let combinedClassification: "malicious" | "benign" | "unknown" = "unknown";
    if (
      crowdsec.classification === "malicious" ||
      misp.classification === "malicious" ||
      spiderfoot.classification === "malicious"
    ) {
      combinedClassification = "malicious";
    } else if (
      crowdsec.classification === "benign" &&
      misp.classification === "benign" &&
      spiderfoot.classification === "benign"
    ) {
      combinedClassification = "benign";
    }

    // ── Port scan (uses SpiderFoot results) ─────────────────────────────
    const portScanResult = await enrichPortScan(ip, spiderfoot.results);

    // ── Upsert merged results into osint_results ────────────────────────
    const { error: upsertError } = await supabaseClient.from("osint_results").upsert(
      {
        target: ip,
        target_type: "ip",
        // CrowdSec fields
        crowdsec_data: crowdsec.raw_decisions,
        crowdsec_classification: crowdsec.classification,
        // SpiderFoot fields
        spiderfoot_scan_id: spiderfoot.scan_id,
        spiderfoot_data: spiderfoot.results,
        spiderfoot_classification: spiderfoot.classification,
        // MISP fields
        misp_data: misp.raw,
        misp_classification: misp.classification,
        // Combined Classification
        combined_classification: combinedClassification,
        // Self-hosted port intelligence
        self_hosted_open_ports: portScanResult.open_ports,
        self_hosted_services: portScanResult.services,
        self_hosted_risk_ports: portScanResult.risk_ports,
        // Timestamp
        fetched_at: new Date().toISOString(),
      },
      { onConflict: "target" }
    );

    if (upsertError) {
      console.error("osint_results upsert error:", upsertError);
    }

    // ── Trigger alerts for critical findings ────────────────────────────
    if (crowdsec.classification === "malicious") {
      supabaseClient.functions
        .invoke("create-alert", {
          body: {
            session_id,
            alert_type: "OSINT_HIT",
            severity: "critical",
            message: `CrowdSec has active ban decisions for IP ${ip}`,
            metadata: {
              ban_count: crowdsec.ban_count,
              decision_types: crowdsec.decision_types,
            },
          },
        })
        .catch((err: any) => console.error("Error invoking create-alert for CrowdSec:", err));
    }

    if (misp.classification === "malicious") {
      supabaseClient.functions
        .invoke("create-alert", {
          body: {
            session_id,
            alert_type: "OSINT_HIT",
            severity: "critical",
            message: `IP ${ip} found in self-hosted MISP threat database with ${misp.event_count} events`,
            metadata: {
              event_count: misp.event_count,
              threat_tags: misp.threat_tags,
            },
          },
        })
        .catch((err: any) => console.error("Error invoking create-alert for MISP:", err));
    }

    if (spiderfoot.classification === "malicious") {
      supabaseClient.functions
        .invoke("create-alert", {
          body: {
            session_id,
            alert_type: "OSINT_HIT",
            severity: "high",
            message: `SpiderFoot scan returned high threat indicators (${spiderfoot.hit_count} hits) for IP ${ip}`,
            metadata: {
              hit_count: spiderfoot.hit_count,
              scan_id: spiderfoot.scan_id,
            },
          },
        })
        .catch((err: any) => console.error("Error invoking create-alert for SpiderFoot:", err));
    }

    // ── Insert behavioral flags ─────────────────────────────────────────
    if (crowdsec.classification === "malicious") {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "CROWDSEC_MALICIOUS",
        description: `IP ${ip} has active CrowdSec ban decisions. Types: ${crowdsec.decision_types.join(", ")}`,
        severity: "critical",
        weight: 30,
      });
    }

    if (misp.classification === "malicious") {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "MISP_IOC_MATCH",
        description: `IP ${ip} found in ${misp.event_count} MISP threat events. Tags: ${misp.threat_tags.slice(0, 5).join(", ")}`,
        severity: "critical",
        weight: 35,
      });
    }

    if (spiderfoot.classification === "malicious") {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "SPIDERFOOT_MALICIOUS",
        description: `SpiderFoot OSINT scan returned high threat findings (${spiderfoot.hit_count} hits) for IP ${ip}`,
        severity: "high",
        weight: 20,
      });
    }

    if (combinedClassification === "malicious") {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "COMBINED_MALICIOUS",
        description: `IP ${ip} classified as overall malicious across self-hosted threat intelligence tools.`,
        severity: "critical",
        weight: 40,
      });
    }

    if (portScanResult.risk_ports.length > 0) {
      await supabaseClient.from("behavioral_flags").insert({
        session_id,
        flag_type: "SELF_HOSTED_RISK_PORT",
        description: `High-risk ports detected on IP ${ip}: ${portScanResult.risk_ports.join(", ")}`,
        severity: "high",
        weight: 15,
      });
    }

    // ── Invoke port-analysis with self-hosted data ──────────────────────
    EdgeRuntime.waitUntil(
      supabaseClient.functions.invoke("port-analysis", {
        body: {
          ip,
          session_id,
          shodan_data: {
            ports: portScanResult.open_ports,
            services: portScanResult.services,
          },
        },
      })
    );

    // ── Invoke calculate-fraud-score ────────────────────────────────────
    EdgeRuntime.waitUntil(
      supabaseClient.functions.invoke("calculate-fraud-score", {
        body: { session_id },
      })
    );

    return new Response(
      JSON.stringify({
        success: true,
        enrichment: {
          crowdsec: { classification: crowdsec.classification, ban_count: crowdsec.ban_count },
          spiderfoot: { classification: spiderfoot.classification, scan_id: spiderfoot.scan_id, hit_count: spiderfoot.hit_count },
          misp: { classification: misp.classification, event_count: misp.event_count },
          combined: combinedClassification,
          ports: {
            open: portScanResult.open_ports.length,
            risk: portScanResult.risk_ports.length,
          },
        },
      }),
      {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        status: 200,
      }
    );
  } catch (error: any) {
    console.error("enrich-ip fatal error:", error);
    return new Response(JSON.stringify({ error: error.message }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      status: 500,
    });
  }
});
