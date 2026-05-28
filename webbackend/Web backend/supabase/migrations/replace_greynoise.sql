-- Migration to replace GreyNoise with CrowdSec, SpiderFoot, and MISP

-- Drop deprecated GreyNoise columns
ALTER TABLE osint_results DROP COLUMN IF EXISTS greynoise_data;
ALTER TABLE osint_results DROP COLUMN IF EXISTS greynoise_classification;

-- Add CrowdSec columns
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS crowdsec_data JSONB;
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS crowdsec_classification TEXT;

-- Add SpiderFoot columns
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS spiderfoot_data JSONB;
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS spiderfoot_classification TEXT;

-- Add MISP columns
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS misp_data JSONB;
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS misp_classification TEXT;

-- Add Combined Classification column
ALTER TABLE osint_results ADD COLUMN IF NOT EXISTS combined_classification TEXT;
