<div align="center">
  <img src="https://raw.githubusercontent.com/shinchxn/VOIP-Tracker/main/webbackend/Web%20backend/src/assets/react.svg" alt="Logo" width="80" height="80">
  <h1 align="center">VOIP-Tracker</h1>
  <p align="center">
    <strong>Advanced Self-Hosted VoIP Threat Intelligence Platform</strong>
    <br />
    <br />
    <a href="https://github.com/shinchxn/VOIP-Tracker/issues">Report Bug</a>
    ·
    <a href="https://github.com/shinchxn/VOIP-Tracker/issues">Request Feature</a>
  </p>

  <!-- Badges -->
  <p align="center">
    <img src="https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React" />
    <img src="https://img.shields.io/badge/TypeScript-007ACC?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript" />
    <img src="https://img.shields.io/badge/Supabase-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white" alt="Supabase" />
    <img src="https://img.shields.io/badge/Docker-2CA5E0?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" />
    <img src="https://img.shields.io/badge/Deno-white?style=for-the-badge&logo=deno&logoColor=black" alt="Deno" />
  </p>
</div>

---

## ⚡ Overview

**VOIP-Tracker** is a comprehensive, privacy-first Threat Intelligence Platform specifically designed to analyze, monitor, and mitigate VoIP (Voice over IP) attacks, toll fraud, and network abuse. 

By leveraging a fully self-hosted stack of open-source OSINT and security tools, VOIP-Tracker eliminates the need for expensive third-party APIs while keeping your threat data secure within your local network.

---

## ✨ Key Features

- 🛡️ **Live SIP & PCAP Analysis:** Deep inspection of SIP signaling and RTP streams to detect malicious behaviors like SIP scanning and toll fraud.
- ⚡ **Real-Time IP Enrichment:** Automatically score incoming IPs using local CrowdSec blocklists and SpiderFoot OSINT data.
- 🔗 **Threat Correlation:** Store and query indicators of compromise using a locally integrated MISP instance.
- 📊 **Interactive Dashboards:** View interactive threat maps, live feeds, and port scanning results with modern, responsive UI components.
- 🔒 **Absolute Privacy:** 100% self-hosted architecture. No data leaves your network.

---

## 🏗 Architecture

The platform runs on a unified Docker bridge network with a modern React frontend and Supabase (PostgreSQL + Deno) backend.

```mermaid
graph TD
    A[React/Vite Frontend] <-->|Realtime WebSockets| B(Supabase PostgreSQL)
    A <-->|REST| C(Supabase Edge Functions)
    
    subgraph Self-Hosted Threat Intel Stack
        C -->|Query| D[CrowdSec :8080]
        C -->|Scan| E[SpiderFoot :5001]
        C -->|IoC lookup| F[MISP :80]
        C -->|Port Scan| G[Natlas/Shodan :5000]
    end
```

---

## 🚀 Getting Started

### Prerequisites

Ensure you have the following installed:
* [Docker](https://www.docker.com/get-started) & Docker Compose (v2)
* [Node.js](https://nodejs.org/) (v18+)
* [Supabase CLI](https://supabase.com/docs/guides/cli)

### 1. Installation

Clone the repository to your local machine:
```sh
git clone https://github.com/shinchxn/VOIP-Tracker.git
cd VOIP-Tracker
```

### 2. Configuration

Secure your deployment by setting up the environment variables:
1. Navigate to the `webbackend` directory.
2. Edit `webbackend/.env` to set your desired passwords and secrets (e.g., `POSTGRES_PASSWORD`, `MISP_ADMIN_PASSWORD`).
3. Update `webbackend/Web backend/.env` with your Supabase URL and Anon Key.

### 3. Launching the Threat Intel Stack

Spin up the entire OSINT and threat detection suite using Docker Compose:
```sh
cd webbackend
docker-compose up -d
```
> *Note: Heavy services like MISP and Natlas may take a few minutes to fully initialize.*

### 4. Database Setup

Apply the database migrations and schema setup using the Supabase CLI:
```sh
npx supabase start
```

### 5. Running the Application

Start the React development server:
```sh
cd "webbackend/Web backend"
npm install
npm run dev
```
🎉 **The application is now live at `http://localhost:5173`**

---

## 📂 Repository Structure

<details>
<summary>Click to expand folder structure</summary>

```text
VOIP-Tracker/
├── webbackend/
│   ├── docker-compose.yml        # Docker stack for self-hosted tools
│   ├── crowdsec/                 # CrowdSec configuration
│   ├── spiderfoot/               # SpiderFoot configuration
│   ├── MISP/                     # MISP data directories
│   ├── shodan/                   # Natlas (Shodan alternative) config
│   ├── Web backend/              # Frontend (React) & Supabase Backend
│   │   ├── src/                  # React UI components
│   │   ├── supabase/             # DB schemas & Edge Functions
│   │   │   ├── functions/        # Deno Edge Functions
│   │   │   └── schema.sql        # Database table definitions
│   │   └── package.json          
│   └── .env                      # Global environment variables
└── README.md
```
</details>

---

## 🛡️ Edge Functions

Our secure backend logic is handled by Supabase Edge Functions (Deno):
* `analyze-sip` - Parses PCAP and SIP trace data.
* `calculate-fraud-score` - Aggregates OSINT data to generate an actionable risk score.
* `enrich-ip` - Queries CrowdSec, SpiderFoot, and MISP for comprehensive IP context.
* `identify-provider` - Identifies Telecom/VoIP provider ASN data.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.

<div align="center">
  Made with ❤️ by the Open Source Community
</div>
