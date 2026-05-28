# VoIP Threat Intelligence Platform — Deployment Guide

This guide details the step-by-step instructions for deploying the **VoIP Threat Intelligence Platform v1.0** backend services on Supabase Cloud, and the React frontend dashboard on Vercel.

---

## Part 1: Supabase Database and Edge Functions Setup

### 1. Create a Supabase Project
1. Log in to the [Supabase Dashboard](https://supabase.com).
2. Click **New Project** and configure:
   - **Name**: `voip-threat-intel`
   - **Region**: `Southeast Asia (Singapore)` (Optimized for low latency with target user bases in India and South Asia).
3. Record the following credentials from the **Settings > API** panel:
   - `PROJECT_REF`: Your project Reference ID (e.g., `abcde12345`)
   - `PROJECT_URL`: `https://your-ref-id.supabase.co`
   - `ANON_PUBLIC_KEY`: The public API key
   - `SERVICE_ROLE_KEY`: The admin secret key (Bypasses RLS - keep extremely secure!)

### 2. Execute Database Schema
Open the **SQL Editor** in the Supabase Dashboard, create a new query, copy the entire contents of `supabase/schema.sql`, and click **Run**. This instantiates the 12 required tables, enables real-time subscriptions, initializes private storage buckets, and sets up RLS policies.

### 3. Save External API Keys (Secrets)
Ensure your OSINT and threat database APIs are linked. Configure the following secrets in the **Settings > Edge Functions** panel or via CLI:
- `SHODAN_API_KEY`
- `ABUSEIPDB_API_KEY`
- `GREYNOISE_API_KEY`
- `CENSYS_API_ID`
- `CENSYS_API_SECRET`
- `NUMVERIFY_API_KEY`
- `GOOGLE_PSE_KEY`
- `GOOGLE_PSE_ENGINE_ID`

To save a secret via the Supabase CLI, run:
```bash
supabase secrets set ABUSEIPDB_API_KEY=your_key_here SHODAN_API_KEY=your_key_here ...
```

### 4. Deploy Deno Edge Functions
Run these bash commands in your terminal to initialize and deploy the eight Edge Functions:

```bash
# Install Supabase CLI globally
npm install -g supabase

# Log in to your Supabase CLI account
supabase login

# Link CLI to the remote Supabase project
# Replace <PROJECT_REF> with your actual project reference ID
supabase link --project-ref <PROJECT_REF>

# Deploy each Edge Function individually
supabase functions deploy ingest-packet --no-verify-jwt
supabase functions deploy analyze-sip --no-verify-jwt
supabase functions deploy identify-provider --no-verify-jwt
supabase functions deploy enrich-ip --no-verify-jwt
supabase functions deploy port-analysis --no-verify-jwt
supabase functions deploy calculate-fraud-score --no-verify-jwt
supabase functions deploy create-alert --no-verify-jwt
supabase functions deploy generate-report --no-verify-jwt
```

---

## Part 2: React Dashboard Vercel Deployment

Deploy the React/Vite/TS dashboard using the Vercel CLI.

```bash
# Install Vercel CLI globally
npm install -g vercel

# Log in to Vercel
vercel login

# Navigate to the React app directory
cd "Web backend"

# Trigger a Vercel project configuration and development link
vercel

# Deploy production bundle
vercel --prod
```

### Configure Frontend Environment Variables
In the **Vercel Project Dashboard > Settings > Environment Variables**, add:
- `VITE_SUPABASE_URL`: Your Supabase Project URL.
- `VITE_SUPABASE_ANON_KEY`: Your Supabase public anonymous key.

---

## Part 3: Handshake Spec for Member 1 (Android Capture App)

Share this exact JSON schema and endpoints configuration with **Member 1 (Android Developer)** to establish the packet capturing handshake:

### 1. Intercept Integration Coordinates
```json
{
  "supabase_url": "https://your-ref-id.supabase.co",
  "supabase_anon_key": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.your-anon-key-here",
  "ingest_endpoint": "https://your-ref-id.supabase.co/functions/v1/ingest-packet",
  "method": "POST",
  "headers": {
    "Content-Type": "application/json",
    "apikey": "your-anon-key-here"
  }
}
```

### 2. Expected JSON Packet Ingest Schema
The Android VPN capture service must issue a POST request containing the following fields:

```json
{
  "src_ip": "198.51.100.42",
  "dst_ip": "103.210.155.1",
  "src_port": 5060,
  "dst_port": 5060,
  "payload_hint": "SIP INVITE",
  "call_id": "call-scpf-78a9c@textnow.me",
  "payload_size": 948,
  "headers": {
    "From": "<sip:fraudster-node@sip.textnow.me>;tag=82937a",
    "To": "<sip:target-victim@103.210.155.1:5060>",
    "Via": "SIP/2.0/UDP 198.51.100.42:5060, SIP/2.0/UDP 172.16.2.1:5060",
    "Contact": "<sip:anonymous@198.51.100.42:5060>",
    "User-Agent": "TextNow SIP Client v3.1",
    "Call-ID": "call-scpf-78a9c@textnow.me",
    "P-Asserted-Identity": "<sip:relay-identity@aws.amazon.com>",
    "body": "v=0\r\no=textnow 5365526 2353687 IN IP4 198.51.100.42\r\ns=TextNowSession..."
  }
}
```
