# VoIP Threat Intelligence Platform — Hackathon Demo Script

This document details the pre-demo preparation checklist and the complete four-minute live presentation script designed to wow the hackathon judges.

---

## Part 1: Pre-Demo Verification Checklist
Confirm all items are green before taking the stage:
- [ ] **Supabase Status**: Confirm project is active and database is responding.
- [ ] **Edge Functions Deployed**: Run `supabase functions list` to ensure all 8 functions are listed. Send test POST requests to verify they return `200` status.
- [ ] **Auth & Realtime Verified**: Ensure WebSocket connections open successfully upon dashboard launch (check network console for green `Live Connection` pill).
- [ ] **OSINT API Integrations**: Ensure keys are configured properly in the Supabase Cloud dashboard Secrets page.
- [ ] **Sample PCAP Downloaded**: Secure the sample wiretap PCAP file containing SIP call captures (e.g. from the VoIPShark cyber forensics repo).
- [ ] **Front-End Online**: Ensure the Vercel app loads cleanly without console exceptions.

---

## Part 2: 4-Minute Presentation Demo Script

### Minute 0:00 - 1:00 — Hook & The Investigator Dashboard
- **Presenter Action**: Screen-share the open dashboard hosted on Vercel. Point to the glowing green `LIVE Connection` indicator in the top right.
- **Narrative**:
  > *"Good afternoon judges. Today we are presenting version 1.0 of the VoIP Threat Intelligence Platform—a next-generation forensic dashboard built specifically for Law Enforcement Agency investigators to intercept, trace, and score virtual VoIP phone numbers used in cybercrime, spoofing, and fraud.
  > As you can see, our dashboard is connected in real-time to our Supabase database over secure WebSockets, ready to stream live packet data as suspects make calls."*

### Minute 1:00 - 2:00 — Simulating a Wiretap Ingest
- **Presenter Action**: Scroll to the bottom right panel, drag-and-drop the sample PCAP file into the `VoIP Wiretap PCAP Ingestor` zone, and click "Upload". Watch the progress log update immediately: "Ingesting packet frame 1 of 3 (SIP INVITE)".
- **Narrative**:
  > *"Right now, we are simulating a live wiretap intercept. When our Android VPN capture app captures an active VoIP packet stream, it sends it immediately to our Supabase backend. We can also ingest raw evidence files directly. 
  > I am dropping a PCAP call file into our wiretap interface. The backend's `ingest-packet` function immediately kicks off, parsing the frame buffers, validating headers, and invoking downstream OSINT lookups asynchronously without stalling the capture stream."*

### Minute 2:00 - 3:00 — Real-Time Forensics & Score Updates
- **Presenter Action**: Point to the new session that just appeared at the top of the `Live Intercept Feed` on the left. Click on it. Immediately show the `Threat Alert Center` firing a high severity alert, the `Behavioral Fraud Core` meter calculating a score (e.g., 70, High), the `OSINT Threat Intelligence` and `Port Exposure Mapping` panels populating, and the `Infrastructure & Relational Graph` populating a gorgeous interactive node map using Cytoscape.js.
- **Narrative**:
  > *"Look at that—our WebSocket feed has prepended the new VoIP session in real time. Clicking the session unlocks the entire forensics breakdown. 
  > Our `analyze-sip` and `identify-provider` edge functions immediately mapped this call to Twilio/TextNow and flagged an active threat score of 70—representing a High Risk profile. 
  > On the right, the `Threat Alert Center` fired a caller-ID spoofing alert because our SIP parser detected that the From header domain did not match the P-Asserted-Identity signature. 
  > In the center, our OSINT panel mapped the IP to a known hosting datacenter with an AbuseIPDB reputation score of 82%, while the Shodan port table shows port 5060 open and unencrypted. Below, you can see our interactive cytoscape map detailing the entire network relation chain."*

### Minute 3:00 - 4:00 — Generating Court-Admissible Evidence
- **Presenter Action**: Scroll to the `LEA Investigation Report Compiler` panel on the bottom left. Type: *"Twilio disposable VoIP number used in tech-support spoofing scam. Spoofed caller ID mapped to hostile AWS instance."* in the Notes field, and click **Generate LEA Report**. When the spinner completes, point to the generated Case ID (e.g., `CASE-XYZ987`) and click the glowing green **Download JSON** button. Open the JSON report.
- **Narrative**:
  > *"To build an airtight legal case, investigators need concrete evidence. I am writing our forensic field notes and clicking 'Generate LEA Report'. 
  > The backend's `generate-report` function runs in parallel across all 12 database tables using Promise.all, compiling the session records, OSINT scores, SIP analysis, and port exposures. 
  > It generates a court-admissible Case Reference ID, serializes the entire dossier, stores it in a secure, private bucket, and generates a secure JSON dossier. This single file contains our entire evidence chain, signed and formatted for legal queries.
  > This is a complete, real-time cyber investigation toolkit—built entirely on a zero-cost infrastructure."*
