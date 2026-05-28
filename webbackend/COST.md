# VoIP Threat Intelligence Platform — Cost Breakdown

This document presents the financial audit and costing breakdown for the **VoIP Threat Intelligence Platform v1.0** hackathon submission. All infrastructure components and API integrations strictly leverage free-tier plans, resulting in a total deployment cost of **0 Rupees / 0 USD**.

---

## Architecture Costing Audit

| Service / Platform | Resource Provided | Monthly Free Tier Quota | Unit Cost | Actual Cost |
| :--- | :--- | :--- | :--- | :--- |
| **Supabase Cloud** | Database (PostgreSQL), Edge Functions (Deno), Storage (Private Buckets) | 500 MB Database Space<br>500,000 Edge Function Invocations<br>1 GB Storage Space | Free Tier | ₹0.00 |
| **Vercel** | Frontend React Dashboard Hosting | Unlimited Projects & Builds<br>100 GB Bandwidth | Free Tier | ₹0.00 |
| **AbuseIPDB API** | Host IP Abuse & Cyber Crime checks | 1,000 Lookups per Day | Free Tier | ₹0.00 |
| **Shodan API** | Passive Port Exposure & Passive DNS Scanning | 100 Host lookups per Month | Developer Free | ₹0.00 |
| **GreyNoise Community** | Malicious Scanner Identification & Censuses | Unlimited Community Lookups | Community Free | ₹0.00 |
| **Google Programmable Search** | Public Threat Database Searching & Scraping | 100 Search Queries per Day | Developer Free | ₹0.00 |
| **Censys Search API** | SSL/TLS & Certificate Analysis | 250 Queries per Month | Free Tier | ₹0.00 |
| **NumVerify API** | Carrier Lookup Database | 100 Requests per Month | Free Tier | ₹0.00 |

### Financial Summary
- **Infrastructure Setup Cost**: ₹0.00 (Zero INR)
- **Monthly Maintenance Cost**: ₹0.00 (Zero INR)
- **Total Operational Cost (LEA/Vercel/Supabase)**: **₹0.00**

---

## Scalability and Free Tier Optimization Strategies

1. **Intelligent Edge Function Caching**: 
   Our Deno `enrich-ip` edge function queries external OSINT APIs sequentially, but first checks the `osint_results` cache. If an IP has been scanned within the last 24 hours, it returns the cached result, preserving critical Shodan and Google PSE API limits.
   
2. **Asynchronous Non-Blocking Execution**:
   Incoming VPN packets from Member 1's Android app invoke `ingest-packet`, which immediately returns a success status back to the device to conserve battery and thread count, using `EdgeRuntime.waitUntil` to run the heavy OSINT lookups in the background.

3. **Storage Cleanup Policies**:
   PCAP uploads to the private `pcap-uploads` storage partition can be routinely scrubbed using PostgreSQL cron schedules or pg_net once successfully parsed, keeping database storage well below the 500 MB limit.
