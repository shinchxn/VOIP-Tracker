# VoIP Threat Intelligence Platform
**Self-Hosted Integration Guide**

This guide provides step-by-step instructions for starting the entire platform from scratch, running entirely on self-hosted infrastructure without any external paid API keys.

---

## 1. Prerequisites & Cloning

Before starting, ensure your system has Git, Docker, Docker Compose, Go, and Python 3 installed.
We have provided an automated setup script that clones all required repositories and installs dependencies.

Run the master setup script from the project root:
```bash
chmod +x setup.sh
./setup.sh
```

This will:
- Clone CrowdSec, SpiderFoot, MISP, and Natlas
- Build CrowdSec from source
- Install SpiderFoot python dependencies
- Setup the MISP `.env` file
- Verify the complete project folder structure

---

## 2. Start Services

Start all intelligence services and the database on the isolated `voip-intel-network`:

```bash
docker compose up -d
```

Verify that all containers are healthy:
```bash
docker compose ps
```

---

## 3. CrowdSec Configuration

Once the `crowdsec` container is healthy, generate the local bouncer API key:

```bash
# Run the automated setup script inside the container
docker exec crowdsec bash /go/src/crowdsec/setup.sh
```

The script will print your `CROWDSEC_BOUNCER_KEY`.
Open the project root `.env` file and update the placeholder:
```env
CROWDSEC_BOUNCER_KEY=your_generated_key_here
```

---

## 4. MISP Configuration

MISP requires manual generation of an API key via its web interface.

1. Navigate to **http://localhost:80** (or your server's IP).
2. Log in using the credentials defined in your `.env` file (Default: `admin@voip-intel.local` / `changeme`).
3. If prompted to change your password, update it.
4. Navigate to **Global Actions -> My Profile** (or Administration -> Auth Keys).
5. Click **Add authentication key**, provide a description (e.g., "VoIP Backend"), and submit.
6. Copy the generated API key.

Open the project root `.env` file and update the placeholder:
```env
MISP_ADMIN_KEY=your_generated_key_here
```

---

## 5. Database Migration

The self-hosted update introduces new schema columns in the Supabase database.

1. Open the Supabase Studio SQL Editor (or connect via your preferred Postgres client to `localhost:5432`).
2. Open `Web backend/supabase/migrations/self_hosted_migration.sql`.
3. Run the complete SQL script to add the required columns for CrowdSec, MISP, SpiderFoot, and Port data.

---

## 6. Edge Functions

Start the Supabase Edge Functions locally. Make sure you are in the `Web backend` directory:

```bash
cd "Web backend"
npx supabase functions serve --env-file ../.env
```

This will start serving `enrich-ip`, `calculate-fraud-score`, and other functions, injecting the self-hosted environment variables you configured.

---

## 7. Verification

Check the health and availability of all platform components:

- **Frontend:** http://localhost:5173 (run `npm run dev` in `Web backend`)
- **CrowdSec:** Container running, functions receive `X-Api-Key` authorization successfully.
- **SpiderFoot:** http://localhost:5001
- **MISP:** http://localhost:80
- **Natlas (Shodan):** http://localhost:5000

When a new call is intercepted in the frontend, the `enrich-ip` edge function will now orchestrate parallel queries against your local SpiderFoot, MISP, and CrowdSec containers. The results will populate the newly updated OSINT Threat Intelligence panel.
