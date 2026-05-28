# VOIP-Tracker: VoIP Threat Intelligence Platform

A comprehensive, self-hosted Threat Intelligence Platform specifically designed to analyze, monitor, and mitigate VoIP (Voice over IP) attacks, fraud, and abuse. 

This platform leverages a modern React/TypeScript frontend, Supabase Edge Functions (Deno) for processing, and a completely self-hosted stack of open-source OSINT and security tools (CrowdSec, SpiderFoot, MISP, and Natlas) to provide real-time threat analysis without relying on expensive third-party APIs.

---

## 🏗 Architecture

- **Frontend:** React + TypeScript (built with Vite), providing real-time dashboards and threat feeds.
- **Backend/API:** Supabase Edge Functions (Deno) for SIP analysis, IP enrichment, fraud scoring, and provider identification.
- **Database:** Supabase PostgreSQL with Realtime enabled for live dashboard updates.
- **Threat Intel Stack (Self-Hosted):**
  - **CrowdSec** (`http://crowdsec:8080`): Threat detection engine for identifying known malicious IPs.
  - **SpiderFoot** (`http://spiderfoot:5001`): Automated OSINT gathering.
  - **MISP** (`http://misp:80`): Malware Information Sharing Platform for storing and correlating threat indicators (IoCs).
  - **Natlas** (`http://shodan:5000`): Self-hosted Shodan alternative for network scanning and port discovery.

---

## 🚀 Features

- **Live SIP Traffic Analysis:** Inspect and analyze SIP signaling and RTP streams to detect malicious behaviors like SIP scanning and toll fraud.
- **Real-Time IP Enrichment:** Automatically score IPs using local CrowdSec blocklists and SpiderFoot OSINT data.
- **Threat Correlation:** Store and query indicators of compromise using MISP.
- **Self-Hosted Privacy:** No external API keys required. All data stays within your local Docker network.
- **Interactive Dashboards:** View interactive maps, threat feeds, and port scanning results with modern UI components.

---

## 🛠 Prerequisites

- Docker and Docker Compose (v2)
- Node.js (v18+)
- Supabase CLI (for local development and database management)

---

## ⚙️ Getting Started

### 1. Clone the Repository

```bash
git clone https://github.com/shinchxn/VOIP-Tracker.git
cd VOIP-Tracker
```

### 2. Configure Environment Variables

The project uses `.env` files to manage secrets. Ensure you configure your variables correctly before starting the stack.

1. Navigate to the `webbackend` directory.
2. Edit `webbackend/.env` to set your desired passwords and secrets (e.g., `POSTGRES_PASSWORD`, `MISP_ADMIN_PASSWORD`).
3. Update `webbackend/Web backend/.env` with your Supabase URL and Anon Key.

### 3. Start the Threat Intel Stack

All OSINT and threat detection tools are managed via Docker Compose.

```bash
cd webbackend
docker-compose up -d
```

*Note: Depending on your system, MISP and Natlas may take a few minutes to fully initialize.*

### 4. Setup the Supabase Database

Ensure you have the Supabase CLI installed, then apply the database migrations and schema setup:

```bash
npx supabase start
```
*(If you are deploying to a remote Supabase instance, use `npx supabase db push` instead).*

### 5. Run the Frontend Development Server

Open a new terminal and start the Vite React frontend:

```bash
cd "webbackend/Web backend"
npm install
npm run dev
```

The application will be available at `http://localhost:5173`.

---

## 📂 Project Structure

```
VOIP-Tracker/
├── webbackend/
│   ├── docker-compose.yml        # Main Docker stack for self-hosted OSINT tools
│   ├── crowdsec/                 # CrowdSec configuration and Dockerfile
│   ├── spiderfoot/               # SpiderFoot configuration
│   ├── MISP/                     # MISP data directories
│   ├── shodan/                   # Natlas (Shodan alternative) config
│   ├── Web backend/              # Frontend (React/Vite) & Supabase Backend
│   │   ├── src/                  # React components, panels, and UI
│   │   ├── supabase/             # Database schemas, migrations, and Edge Functions
│   │   │   ├── functions/        # Deno Edge Functions (enrich-ip, analyze-sip, etc.)
│   │   │   └── schema.sql        # Database table and index definitions
│   │   └── package.json          
│   └── .env                      # Global environment variables
└── README.md
```

---

## 🛡️ Edge Functions

The platform uses Supabase Edge Functions to securely process data. The core functions include:
- `analyze-sip`: Parses PCAP and SIP trace data.
- `calculate-fraud-score`: Aggregates OSINT data to generate a risk score.
- `enrich-ip`: Queries CrowdSec, SpiderFoot, and MISP for IP context.
- `create-alert`: Triggers realtime notifications for high-risk activity.
- `identify-provider`: Identifies Telecom/VoIP provider ASN data.

---

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.
