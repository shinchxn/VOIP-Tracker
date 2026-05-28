# PROMPT — WEB DEVELOPER
# VoIP Threat Intelligence Platform — Full Web Dashboard & Backend
# CT-OSINT-05 | Hackathon Build Prompt | Pure English Version

---

## HOW TO USE THIS PROMPT

Copy everything from the "BEGIN PROMPT" marker below and paste it directly into an AI coding assistant such as Claude, GPT-4, or Cursor. The prompt is written to instruct the model to produce complete, production-ready, non-truncated code for every single file. Do not summarise or shorten any section when sending this prompt.

---

## BEGIN PROMPT

You are a senior full-stack engineer and cybersecurity developer. You are building the complete backend and web dashboard for a VoIP Threat Intelligence Platform designed for Law Enforcement Agency investigators. This platform is the web component of a two-member hackathon project. The Android member captures live network packets from a VPN service on a mobile device and sends the packet metadata as JSON to your Supabase backend. Your job is to build everything on the web side: the Supabase PostgreSQL database, eight Supabase Edge Functions written in Deno and TypeScript, a React and TypeScript frontend dashboard deployed on Vercel, and Supabase Realtime WebSocket subscriptions connecting the backend to the dashboard in real time.

You must write every file in full. Do not write placeholder comments like "add logic here" or "implement this later." Do not truncate any file. Every function, every component, every hook, and every configuration file must be written completely from the first line to the last line. This is a hackathon submission and judges will run the code directly.

---

## SECTION 1 — PROJECT OVERVIEW AND SYSTEM ARCHITECTURE

The platform is called VoIP Threat Intelligence Platform version one point zero. Its purpose is to help cybercrime investigators trace virtual phone numbers and VoIP calls used in harassment, fraud, and cyberbullying. When a suspect makes a VoIP call, the Android app captures the packet metadata and sends it to the web backend. The backend enriches the data through multiple OSINT APIs, scores the call for fraud probability, identifies the VoIP provider, analyses SIP headers, maps open ports, and generates a downloadable investigation report.

The system has three layers. The first layer is the Android app operated by Member 1, which is outside your scope. It sends JSON POST requests containing SIP packet metadata to your Supabase Edge Function endpoint. The second layer is Supabase Cloud, which you build and own. It contains a PostgreSQL database with twelve tables, eight Edge Functions written in Deno TypeScript, three storage buckets, and Supabase Realtime broadcasting over WebSockets. The third layer is the React dashboard hosted on Vercel, which connects to Supabase via the JavaScript SDK and displays live data to investigators.

---

## SECTION 2 — TECHNOLOGY STACK

Use the following technologies exactly. Do not substitute alternatives.

For the database, use Supabase PostgreSQL. For the backend API logic, use Supabase Edge Functions written in Deno with TypeScript. For real-time push from the backend to the dashboard, use Supabase Realtime over WebSocket. For file storage of PCAP uploads and investigation reports, use Supabase Storage. For user authentication, use Supabase Auth. For the frontend, use React with Vite and TypeScript. For styling, use Tailwind CSS. For the infrastructure relationship graph, use Cytoscape.js. For the packet timeline chart, use D3.js. For all other charts and graphs including the fraud score meter, use Recharts. For hosting the frontend, use Vercel on the free tier. For OSINT enrichment, integrate Shodan, AbuseIPDB, GreyNoise, Censys, NumVerify, and Google Programmable Search Engine.

---

## SECTION 3 — SUPABASE PROJECT SETUP

Write step-by-step instructions for creating the Supabase project. The project should be named voip-threat-intel and the region should be Southeast Asia Singapore for low latency with the target user base in India and South Asia. Explain where to find the Project URL, the anon public key, and the service role key, and how to store them securely.

Write instructions for storing all external API keys as Supabase Edge Function secrets using the Supabase Dashboard under Settings, then Edge Functions, then Secrets. The secrets that must be stored are: SHODAN_API_KEY, ABUSEIPDB_API_KEY, GREYNOISE_API_KEY, CENSYS_API_ID, CENSYS_API_SECRET, NUMVERIFY_API_KEY, GOOGLE_PSE_KEY, and GOOGLE_PSE_ENGINE_ID.

---

## SECTION 4 — DATABASE SCHEMA

Write the complete SQL schema to be executed in the Supabase SQL Editor. Do not skip any table, column, data type, default value, or constraint. Write every CREATE TABLE statement in full.

The database must contain the following twelve tables.

The first table is called sessions. It stores active VoIP call sessions. Columns are: id as UUID primary key with default gen_random_uuid, created_at as timestamptz defaulting to now, call_id as text, src_ip as text, dst_ip as text, src_port as integer, dst_port as integer, sip_domain as text, provider as text, provider_confidence as integer, platform_type as text with allowed values of disposable, enterprise, and consumer, risk_score as integer defaulting to zero, risk_level as text defaulting to LOW with allowed values of LOW, MODERATE, HIGH, and CRITICAL, status as text defaulting to active with allowed values of active, ended, and flagged, duration_sec as integer, and protocol as text with allowed values of SIP, RTP, STUN, and WebRTC.

The second table is called packets. It stores raw packet metadata. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, captured_at as timestamptz defaulting to now, protocol as text, src_ip as text, dst_ip as text, src_port as integer, dst_port as integer, payload_size as integer, flags as text, and raw_metadata as JSONB.

The third table is called sip_analysis. It stores parsed SIP header analysis. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, analyzed_at as timestamptz defaulting to now, from_uri as text, to_uri as text, via_headers as JSONB, contact_uri as text, user_agent as text, call_id as text, codecs as text array, rtp_endpoints as JSONB, proxy_chain_depth as integer defaulting to zero, spoofing_detected as boolean defaulting to false, paid_header as text for the P-Asserted-Identity header value, sip_stack as text for the detected SIP software such as Asterisk FreeSWITCH Kamailio or Twilio, and raw_headers as JSONB containing all headers.

The fourth table is called rtp_statistics. It stores RTP audio stream statistics. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, recorded_at as timestamptz defaulting to now, src_ip as text, dst_ip as text, jitter_ms as float defaulting to zero, packet_loss_pct as float defaulting to zero, duration_sec as integer, codec as text, ssrc as text, packet_count as integer, burst_anomaly as boolean defaulting to false, and avg_interval_ms as float.

The fifth table is called infrastructure. It stores IP address and ASN enrichment data. Columns are: id as UUID primary key, ip as text with a unique constraint, asn as text, asn_org as text, hosting_provider as text, country as text, city as text, latitude as float, longitude as float, is_vps as boolean defaulting to false, is_datacenter as boolean defaulting to false, is_tor as boolean defaulting to false, is_proxy as boolean defaulting to false, sip_server as boolean defaulting to false, and enriched_at as timestamptz defaulting to now.

The sixth table is called osint_results. It stores enrichment results from all external OSINT APIs. Columns are: id as UUID primary key, target as text, target_type as text with allowed values of ip and domain, shodan_data as JSONB, censys_data as JSONB, whois_data as JSONB, abuseipdb_score as integer defaulting to zero, abuseipdb_reports as integer defaulting to zero, greynoise_data as JSONB, greynoise_classification as text, google_pse_hits as JSONB, numverify_data as JSONB, and fetched_at as timestamptz defaulting to now.

The seventh table is called port_scan_results. It stores passive port scan data sourced from Shodan. Columns are: id as UUID primary key, ip as text, session_id as UUID foreign key referencing sessions with cascade delete, open_ports as JSONB containing an array of objects each with port number, service name, and risk level, risk_ports as text array, admin_exposed as boolean defaulting to false, sip_unencrypted as boolean defaulting to false, stun_exposed as boolean defaulting to false, total_open_ports as integer defaulting to zero, risk_level as text defaulting to LOW, and scanned_at as timestamptz defaulting to now.

The eighth table is called behavioral_flags. It stores individual fraud indicator flags detected per session. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, flag_type as text, description as text, severity as text with allowed values of low medium high and critical, weight as integer, and detected_at as timestamptz defaulting to now.

The ninth table is called fraud_scores. It stores the aggregated fraud score calculated from all behavioral flags. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, total_score as integer defaulting to zero, risk_level as text defaulting to LOW, score_breakdown as JSONB containing a map of flag type to weight, flags_triggered as text array, and calculated_at as timestamptz defaulting to now.

The tenth table is called provider_identification. It stores the result of VoIP provider fingerprinting. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, identified_provider as text, provider_type as text with allowed values of disposable enterprise consumer and unknown, confidence_pct as integer defaulting to zero, fingerprint_method as text with allowed values of sip_domain asn user_agent and tls_cert, number_type as text with allowed values of voip mobile landline and unknown, and identified_at as timestamptz defaulting to now.

The eleventh table is called reports. It stores generated investigation reports. Columns are: id as UUID primary key, case_id as text unique defaulting to a generated case number in the format CASE- followed by uppercase characters, session_id as UUID foreign key referencing sessions with cascade delete, analyst_notes as text, report_data as JSONB containing the full structured report, pdf_url as text, json_url as text, and created_at as timestamptz defaulting to now.

The twelfth table is called alerts. It stores the live alert feed. Columns are: id as UUID primary key, session_id as UUID foreign key referencing sessions with cascade delete, alert_type as text with allowed values of FRAUD OSINT_HIT PORT_EXPOSED and SPOOFING, severity as text with allowed values of low medium high and critical, message as text, metadata as JSONB, is_read as boolean defaulting to false, and created_at as timestamptz defaulting to now.

After all CREATE TABLE statements, write the SQL to enable Supabase Realtime on the sessions, alerts, fraud_scores, behavioral_flags, and packets tables using ALTER PUBLICATION supabase_realtime ADD TABLE. Then write the performance index creation statements covering: an index on packets by session_id, an index on sip_analysis by session_id, an index on fraud_scores by session_id, a partial index on alerts filtering only unread rows, an index on sessions by risk_level, and an index on osint_results by target.

---

## SECTION 5 — SUPABASE STORAGE BUCKETS

Write the SQL to create three storage buckets named pcap-uploads, investigation-reports, and evidence-exports. All three buckets should be private and not publicly accessible. After creating the buckets, write the Row Level Security policies that allow authenticated users to upload to pcap-uploads and to read from investigation-reports.

---

## SECTION 6 — SUPABASE EDGE FUNCTIONS

Write all eight Edge Functions in full using Deno and TypeScript. Each function must be in its own file under the path supabase/functions/function-name/index.ts. Write every function completely with no truncation.

### Edge Function 1: ingest-packet

This function is the entry point for all data arriving from the Android app. It accepts HTTP POST requests containing JSON packet metadata. It must first detect the VoIP protocol from the packet by examining the source port, destination port, and payload hint string. The detection logic must map port 5060 to SIP, port 5061 to SIP-TLS, port 3478 to STUN, port 5349 to STUN-TLS, and must use payload content hints for additional detection. If no session ID is included in the packet, the function must create a new row in the sessions table. It must then insert the packet into the packets table. If the detected protocol is SIP or SIP-TLS, it must asynchronously invoke the analyze-sip edge function using EdgeRuntime.waitUntil so the caller is not blocked. If the packet contains a non-private source IP address, it must also asynchronously invoke the enrich-ip edge function. The function must return a JSON response containing the session ID, detected protocol, and a success flag.

### Edge Function 2: analyze-sip

This function parses SIP protocol headers and extracts intelligence from them. It accepts a packet object and a session ID. It must extract the From URI, To URI, Via headers, Contact URI, User-Agent string, Call-ID, and the P-Asserted-Identity header. It must parse the Via headers by splitting on commas to determine the proxy chain depth, which is the number of SIP proxy hops the call passed through. It must detect the SIP stack software by matching the User-Agent string against a known list that includes Asterisk PBX, FreeSWITCH, Kamailio, Twilio, PJSIP, OpenSIPS, Linphone, and Zoiper. It must detect caller ID spoofing by comparing the domain in the From URI with the domain in the P-Asserted-Identity header; if they differ, spoofing is flagged as true. It must extract audio codecs from the SDP body by checking for the presence of PCMU, PCMA, Opus, and G722 strings. After parsing, it must insert a row into sip_analysis. It must update the sessions table with the detected SIP domain. It must then invoke the identify-provider edge function. If spoofing was detected, it must invoke the create-alert edge function with alert type SPOOFING and severity high. If the proxy chain depth exceeds two hops, it must insert a behavioral flag of type DEEP_PROXY_CHAIN with severity high and weight 15 into the behavioral_flags table.

### Edge Function 3: identify-provider

This function fingerprints the VoIP provider by comparing SIP domain, User-Agent string, and ASN against a curated provider database. The provider database must include at minimum: Twilio classified as enterprise with SIP domains twilio.com and sip.twilio.com and ASN AS54220; TextNow classified as disposable with SIP domain sip.textnow.me and ASN AS396507; Google Voice classified as consumer with SIP domain voice.google.com and ASN AS15169; Vonage classified as enterprise with SIP domains nexmo.com and vonage.com and ASN AS19905; Bandwidth classified as enterprise with SIP domain bandwidth.com and ASN AS13649; Hushed classified as disposable with ASN AS16509; Sideline classified as disposable with ASN AS14618; Pinger and TextFree classified as disposable with SIP domains pinger.com and textfree.us; and OpenPhone classified as consumer with SIP domain openphone.com. The matching priority is: User-Agent pattern match at ninety-five percent confidence, SIP domain match at ninety percent confidence, and ASN match at eighty percent confidence. The function must look up the ASN from the infrastructure table for the given source IP. It must insert the result into provider_identification, update the sessions table with the provider name and confidence, and if the identified provider type is disposable, insert a behavioral flag of type DISPOSABLE_VOIP_PLATFORM with severity high and weight 25. Finally it must invoke the calculate-fraud-score edge function.

### Edge Function 4: enrich-ip

This function enriches an IP address by querying four external OSINT APIs sequentially. It must first check if the IP is private by testing whether it begins with 192.168., 10., or 172.16., or equals 127.0.0.1, and skip enrichment for private IPs. It must then check the osint_results table for a cached result less than twenty-four hours old and return early if a fresh result exists. For new IPs, it must query Shodan using the host lookup endpoint, AbuseIPDB using the check endpoint with a ninety-day lookback, GreyNoise using the community endpoint, and Google Programmable Search Engine to find if the IP appears in any public threat databases or news. All four queries must use try-catch blocks so that a failure in one API does not prevent the others from running. After all queries complete, it must save the combined results to the osint_results table using upsert on the target column. It must also save infrastructure data to the infrastructure table including ASN, organisation, country, city, latitude, longitude, datacenter flag, and SIP server flag derived from whether port 5060 appears in the Shodan ports list. If the AbuseIPDB abuse confidence score exceeds fifty, it must insert a behavioral flag of type ABUSEIPDB_REPORTED with severity critical if the score exceeds seventy-five and high otherwise, with weight 20. If the Shodan data indicates the IP belongs to a datacenter or hosting provider, it must insert a behavioral flag of type VPS_HOSTED_SIP with severity high and weight 20. Finally it must invoke the port-analysis edge function, passing the Shodan data so no additional API call is needed.

### Edge Function 5: port-analysis

This function analyses the port exposure of a SIP infrastructure IP address using the open ports list obtained from Shodan. It must maintain an internal port risk mapping table covering at minimum: port 5060 mapped to SIP Unencrypted at HIGH risk, port 5061 mapped to SIP over TLS at LOW risk, port 3478 mapped to STUN/TURN at MEDIUM risk, port 5349 mapped to STUN/TURN TLS at LOW risk, port 8080 mapped to Admin Panel at CRITICAL risk, port 8443 mapped to Secure Admin at MEDIUM risk, port 4569 mapped to IAX2 Asterisk at HIGH risk, port 2000 mapped to SCCP Cisco at MEDIUM risk, port 8888 mapped to WebRTC Signaling at MEDIUM risk, port 22 mapped to SSH at HIGH risk, and port 23 mapped to Telnet at CRITICAL risk. For each open port found in the Shodan data, the function must look up its risk level and build an enriched port object. It must track boolean flags for admin_exposed when port 8080 is present, sip_unencrypted when port 5060 is present, and stun_exposed when port 3478 is present. It must determine the overall maximum risk level across all open ports. It must insert the results into port_scan_results. If the admin panel port is exposed, it must insert a behavioral flag of type ADMIN_PORT_EXPOSED with severity critical and weight 10. If unencrypted SIP port 5060 is exposed, it must insert a behavioral flag of type SIP_UNENCRYPTED_EXPOSED with severity high and weight 10 and invoke the create-alert edge function.

### Edge Function 6: calculate-fraud-score

This function aggregates all behavioral flags for a session and calculates a total fraud score from zero to one hundred. It must define a static weight table assigning specific integer weights to each flag type. The weight table must include at minimum: DISPOSABLE_VOIP_PLATFORM at 25, VPS_HOSTED_SIP at 20, SPOOFED_CALLER_ID at 25, DEEP_PROXY_CHAIN at 15, SIP_UNENCRYPTED_EXPOSED at 10, KNOWN_BAD_ASN at 15, FRESH_DOMAIN at 20, ABUSEIPDB_REPORTED at 20, ROBOCALL_TIMING at 30, GEOGRAPHIC_IMPOSSIBILITY at 20, BURST_RTP_ANOMALY at 15, ADMIN_PORT_EXPOSED at 10, IAX2_EXPOSED at 10, and TELNET_EXPOSED at 15. The function must fetch all behavioral flags for the given session, sum their weights, and cap the total at 100. It must determine the risk level as CRITICAL for scores of 81 and above, HIGH for scores between 61 and 80, MODERATE for scores between 31 and 60, and LOW for scores of 30 and below. It must upsert the result into fraud_scores using session_id as the conflict key, and update the risk_score and risk_level fields in the sessions table. If the total score is 61 or above, it must invoke the create-alert edge function with alert type FRAUD and severity matching the risk level.

### Edge Function 7: create-alert

This function is a simple insertion helper used by all other edge functions to write to the alerts table. It accepts a session_id, alert_type, severity, message, and optional metadata object. It inserts a new row into the alerts table with is_read defaulting to false. Because the alerts table is enabled for Supabase Realtime, this insert automatically pushes the alert to all subscribed dashboard clients over WebSocket without any additional code.

### Edge Function 8: generate-report

This function assembles a complete investigation report for a given session. It accepts a session_id and optional analyst_notes string. It must query all twelve database tables in parallel using Promise.all to collect the session record, SIP analysis, RTP statistics, infrastructure data, OSINT results, port scan results, behavioral flags, fraud score, and provider identification. It must build a structured report object containing: a case ID in the format CASE- followed by a short alphanumeric string, the generation timestamp, an executive summary section containing the risk level, fraud score, provider name, provider type, a list of all key findings derived from the flag descriptions, and a recommendation string that says IMMEDIATE INVESTIGATION REQUIRED for scores of 61 and above and MONITOR AND LOG otherwise; a call intelligence section with the source IP, destination IP, SIP domain, protocol, status, duration, and timestamp; a full SIP analysis section; a full RTP statistics section; an infrastructure analysis section; an OSINT findings section; a port exposure section; a provider intelligence section with provider name, type, confidence percentage, and identification method; and a behavioural analysis section containing all flags, the total flag count, the fraud score, the risk level, and the full score breakdown. Finally there must be an evidence chain section with the session ID, report timestamp, analyst notes, and a list of data sources used. The function must serialise this report to JSON, upload it to the investigation-reports storage bucket, retrieve the public URL of the uploaded file, store the report record in the reports table including the JSON URL, and return the case ID and JSON URL to the caller.

---

## SECTION 7 — DEPLOYING EDGE FUNCTIONS

Write the complete set of bash commands to install the Supabase CLI globally via npm, log in to the CLI, initialise the project, link to the remote project using the project reference ID, and deploy all eight edge functions individually.

---

## SECTION 8 — REACT DASHBOARD

Write the complete React and TypeScript frontend for the investigator dashboard. The project must be created using Vite with the React TypeScript template. Install the following packages: @supabase/supabase-js, cytoscape, recharts, d3, tailwindcss, @tailwindcss/vite, lucide-react, and react-hot-toast.

Write every single file below in full with complete implementations. None of these files may be left as a stub or skeleton.

### File: tailwind.config.js

Write the full Tailwind configuration. Extend the theme with a custom threat colour palette where threat-low maps to hex 22c55e, threat-moderate maps to hex f59e0b, threat-high maps to hex ef4444, and threat-critical maps to hex 7c3aed.

### File: src/lib/supabase.ts

Write the Supabase client initialisation using createClient with the Vite environment variables VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.

### File: .env

Write the template environment variable file with placeholder values for VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.

### File: src/hooks/useSessions.ts

Write the custom React hook for subscribing to live session data. On mount it must query the sessions table ordered by created_at descending limited to twenty rows and store the result in React state. It must then open a Supabase Realtime channel subscription on the sessions table listening for all events. On INSERT it must prepend the new session to the state array. On UPDATE it must replace the existing session in the array by matching on ID. It must clean up the channel subscription on unmount.

### File: src/hooks/useAlerts.ts

Write the custom React hook for subscribing to live alert data. On mount it must query the alerts table ordered by created_at descending limited to fifty rows and store the result in React state. It must then open a Supabase Realtime channel subscription listening for INSERT events on the alerts table and prepend each new alert to the state array. It must clean up on unmount.

### File: src/hooks/useFraudScore.ts

Write a custom React hook that accepts a session ID and subscribes to the fraud score for that session in real time. It must query the fraud_scores table for the given session ID and subscribe to UPDATE events.

### File: src/components/shared/RiskBadge.tsx

Write a reusable component that accepts a risk level string and renders a styled pill badge. The badge colour must use the threat colour palette: green for LOW, amber for MODERATE, red for HIGH, and purple for CRITICAL.

### File: src/components/shared/StatCard.tsx

Write a reusable metric card component that accepts a title string, value string or number, an optional subtitle string, and an optional colour accent. It must render as a dark-themed card panel with clear typography.

### File: src/components/shared/LiveIndicator.tsx

Write a component that renders a pulsing animated green dot with the text LIVE beside it, indicating that the dashboard is receiving real-time data.

### File: src/components/panels/SessionsPanel.tsx

Write the live sessions panel component. It must use the useSessions hook to receive real-time session data. It must render a scrollable table or card list showing each session with: the call ID, source IP, destination IP, SIP domain, detected provider, platform type, risk level shown as a RiskBadge, protocol, and the session start time formatted as a human-readable local time string. Each session row must be clickable. When a session is clicked, the component must call an onSessionSelect callback prop with the session object so the parent dashboard can update the selected session for the other panels.

### File: src/components/panels/AlertsFeed.tsx

Write the live alerts feed component. It must use the useAlerts hook and render a scrollable list of alert cards. Each alert card must display the alert type, severity shown with an appropriate icon and colour, the message text, and the timestamp formatted as a relative time string such as "2 minutes ago." Critical severity alerts must use a distinct visual style such as a red left border or red background tint. Unread alerts must appear visually distinct from read alerts.

### File: src/components/panels/FraudMeter.tsx

Write the fraud score gauge panel. It accepts a selected session object as a prop. It must use the useFraudScore hook with the session ID and render a Recharts radial bar chart or gauge chart displaying the fraud score from zero to one hundred. The fill colour of the gauge must dynamically match the threat colour palette based on the current risk level. Below the gauge it must display the numeric score, the risk level text using a RiskBadge, and a list of all triggered flag types with their individual weights shown as small labelled bars or tags.

### File: src/components/panels/OSINTPanel.tsx

Write the OSINT intelligence panel. It accepts a selected session object as a prop. On load and whenever the session changes, it must query the osint_results and infrastructure tables for the source IP of the selected session. It must display: the AbuseIPDB confidence score as a progress bar, the AbuseIPDB total report count, the GreyNoise classification with a colour-coded label, the Shodan organisation and ASN, datacenter and VPS flags shown as boolean badges, and the country and city. If Google PSE results exist, it must show the number of public web hits found for that IP.

### File: src/components/panels/PortTable.tsx

Write the port exposure table panel. It accepts a selected session object as a prop. It must query the port_scan_results table for the selected session. It must render a table with columns for port number, service name, and risk level. Each row's risk level cell must be coloured according to the threat palette. At the top it must show summary flags as icon-labelled pills for admin panel exposed, SIP unencrypted, and STUN exposed.

### File: src/components/panels/BehaviorFeed.tsx

Write the behavioural flags feed panel. It accepts a selected session object as a prop. It must query and subscribe to the behavioral_flags table for the selected session. It must render each flag as a card showing the flag type as a title, the description as body text, the severity as a coloured badge, and the weight as a small numeric label. Cards must be sorted by severity from critical down to low.

### File: src/components/panels/InfraMap.tsx

Write the infrastructure relationship graph panel using Cytoscape.js. It accepts a selected session as a prop. It must query the infrastructure, sessions, sip_analysis, and port_scan_results tables to build a graph. Nodes must represent the source IP, destination IP, SIP domain, and detected provider. Edges must represent relationships such as "calls", "routes through", and "hosted by." Node colours must reflect risk level using the threat palette. The Cytoscape layout must use the cose algorithm for automatic spacing. The panel must show a legend explaining what each node type and edge type represents.

### File: src/components/panels/ReportPanel.tsx

Write the investigation report generation panel. It accepts a session ID as a prop. It must show a text area for the investigator to enter analyst notes. It must have a button labelled Generate LEA Report that calls the generate-report edge function via supabase.functions.invoke passing the session ID and analyst notes. While generating it must show a loading spinner. When the report is ready it must show a download button labelled Download JSON Report that links to the returned JSON URL. It must also show the case ID prominently so the investigator can reference it.

### File: src/components/upload/PcapUploader.tsx

Write the PCAP file upload component. It must render a drag-and-drop zone styled with a dashed border that accepts files with extensions .pcap and .pcapng. When a file is selected it must first upload the file to the pcap-uploads Supabase storage bucket. It must then read the file as an ArrayBuffer and simulate packet parsing. For each simulated packet it must call the ingest-packet edge function via supabase.functions.invoke. It must show a progress status message updating as the packets are processed. Write a helper function called generateSimulatedPackets that returns a realistic sample SIP packet with a TextNow source, an Indian mobile destination, multiple Via relay hops indicating a proxy chain, a P-Asserted-Identity header pointing to an AWS cloud address to trigger spoofing detection, and all required fields populated.

### File: src/components/Dashboard.tsx

Write the main dashboard layout component. It must use a dark theme with a background colour close to hex 0f1117. It must render a top navigation bar containing the application title VoIP Threat Intelligence Platform, a LiveIndicator component, and a count of unread alerts shown as a red badge. It must use a CSS grid layout to arrange all panels. The layout must show the SessionsPanel spanning the left column, the AlertsFeed in the top right, the FraudMeter below the alerts feed, the OSINTPanel in the centre column, the PortTable beside it, the BehaviorFeed below those, the InfraMap spanning the full width of the lower section, and the ReportPanel and PcapUploader side by side at the bottom. It must manage a selectedSession state variable and pass it as a prop to all panels that need it.

### File: src/App.tsx

Write the root App component that renders the Toaster from react-hot-toast and the Dashboard component.

---

## SECTION 9 — DEPLOYMENT

Write the complete set of commands for deploying the React frontend to Vercel using the Vercel CLI. Include the commands for installing the CLI globally, logging in, and running a production deployment. Explain how to set the VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY environment variables in the Vercel dashboard.

Write the JSON object format that you will share with Member 1 (Android developer) containing the Supabase project URL, the anon key, the full ingest-packet Edge Function URL, and the expected JSON packet schema with all field names and data types.

---

## SECTION 10 — DEMO SCRIPT

Write a complete demo checklist and script for the hackathon presentation. The checklist must cover all pre-demo verification steps including confirming the Supabase project is live, all eight edge functions are deployed and returning 200 responses, the React dashboard is accessible on Vercel, all API keys are configured, and a sample PCAP file from the VoIPShark repository has been downloaded. Write the four-minute live demo script explaining which actions to take on screen and what each action demonstrates to the judges, covering: opening the dashboard, uploading the sample PCAP, watching the live session appear, showing the fraud score update in real time, showing the OSINT panel populate, showing the alert fire, clicking generate report, and downloading the JSON report.

---

## SECTION 11 — COST BREAKDOWN

Write a complete cost analysis table for all services used. All services must be on free tiers. Supabase free tier provides 500 megabytes of database and 500,000 edge function invocations per month. Vercel free tier provides unlimited deployments. Shodan free tier provides 100 lookups per month. AbuseIPDB free tier provides 1,000 checks per day. GreyNoise community API is free. Google Programmable Search Engine free tier provides 100 queries per day. The total monthly cost must be zero rupees.

---

## CRITICAL OUTPUT REQUIREMENTS

You must produce the complete source code for every single file listed above without any truncation, without any placeholder comments, and without any summarisation. Every file must be written from its opening line to its closing line. If any file is long, continue writing it in full. Do not stop mid-file and say "and so on." Do not write "the rest of this function follows the same pattern." Do not skip any component or hook. Write everything.

## END PROMPT
