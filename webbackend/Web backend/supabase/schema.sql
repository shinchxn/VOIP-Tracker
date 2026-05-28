-- VoIP Threat Intelligence Platform Database Schema

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. sessions
CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    created_at TIMESTAMPTZ DEFAULT now(),
    call_id TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    sip_domain TEXT,
    provider TEXT,
    provider_confidence INTEGER,
    platform_type TEXT CHECK (platform_type IN ('disposable', 'enterprise', 'consumer')),
    risk_score INTEGER DEFAULT 0,
    risk_level TEXT DEFAULT 'LOW' CHECK (risk_level IN ('LOW', 'MODERATE', 'HIGH', 'CRITICAL')),
    status TEXT DEFAULT 'active' CHECK (status IN ('active', 'ended', 'flagged')),
    duration_sec INTEGER,
    protocol TEXT CHECK (protocol IN ('SIP', 'RTP', 'STUN', 'WebRTC'))
);

-- 2. packets
CREATE TABLE packets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    captured_at TIMESTAMPTZ DEFAULT now(),
    protocol TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    payload_size INTEGER,
    flags TEXT,
    raw_metadata JSONB
);

-- 3. sip_analysis
CREATE TABLE sip_analysis (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    analyzed_at TIMESTAMPTZ DEFAULT now(),
    from_uri TEXT,
    to_uri TEXT,
    via_headers JSONB,
    contact_uri TEXT,
    user_agent TEXT,
    call_id TEXT,
    codecs TEXT[],
    rtp_endpoints JSONB,
    proxy_chain_depth INTEGER DEFAULT 0,
    spoofing_detected BOOLEAN DEFAULT false,
    paid_header TEXT,
    sip_stack TEXT,
    raw_headers JSONB
);

-- 4. rtp_statistics
CREATE TABLE rtp_statistics (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    recorded_at TIMESTAMPTZ DEFAULT now(),
    src_ip TEXT,
    dst_ip TEXT,
    jitter_ms FLOAT DEFAULT 0,
    packet_loss_pct FLOAT DEFAULT 0,
    duration_sec INTEGER,
    codec TEXT,
    ssrc TEXT,
    packet_count INTEGER,
    burst_anomaly BOOLEAN DEFAULT false,
    avg_interval_ms FLOAT
);

-- 5. infrastructure
CREATE TABLE infrastructure (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ip TEXT UNIQUE,
    asn TEXT,
    asn_org TEXT,
    hosting_provider TEXT,
    country TEXT,
    city TEXT,
    latitude FLOAT,
    longitude FLOAT,
    is_vps BOOLEAN DEFAULT false,
    is_datacenter BOOLEAN DEFAULT false,
    is_tor BOOLEAN DEFAULT false,
    is_proxy BOOLEAN DEFAULT false,
    sip_server BOOLEAN DEFAULT false,
    enriched_at TIMESTAMPTZ DEFAULT now()
);

-- 6. osint_results
CREATE TABLE osint_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target TEXT UNIQUE,
    target_type TEXT CHECK (target_type IN ('ip', 'domain')),
    shodan_data JSONB,
    censys_data JSONB,
    whois_data JSONB,
    abuseipdb_score INTEGER DEFAULT 0,
    abuseipdb_reports INTEGER DEFAULT 0,
    crowdsec_data JSONB,
    crowdsec_classification TEXT,
    spiderfoot_data JSONB,
    spiderfoot_classification TEXT,
    misp_data JSONB,
    misp_classification TEXT,
    combined_classification TEXT,
    google_pse_hits JSONB,
    numverify_data JSONB,
    fetched_at TIMESTAMPTZ DEFAULT now()
);

-- 7. port_scan_results
CREATE TABLE port_scan_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ip TEXT,
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    open_ports JSONB,
    risk_ports TEXT[],
    admin_exposed BOOLEAN DEFAULT false,
    sip_unencrypted BOOLEAN DEFAULT false,
    stun_exposed BOOLEAN DEFAULT false,
    total_open_ports INTEGER DEFAULT 0,
    risk_level TEXT DEFAULT 'LOW',
    scanned_at TIMESTAMPTZ DEFAULT now()
);

-- 8. behavioral_flags
CREATE TABLE behavioral_flags (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    flag_type TEXT,
    description TEXT,
    severity TEXT CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    weight INTEGER,
    detected_at TIMESTAMPTZ DEFAULT now()
);

-- 9. fraud_scores
CREATE TABLE fraud_scores (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE UNIQUE,
    total_score INTEGER DEFAULT 0,
    risk_level TEXT DEFAULT 'LOW',
    score_breakdown JSONB,
    flags_triggered TEXT[],
    calculated_at TIMESTAMPTZ DEFAULT now()
);

-- 10. provider_identification
CREATE TABLE provider_identification (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    identified_provider TEXT,
    provider_type TEXT CHECK (provider_type IN ('disposable', 'enterprise', 'consumer', 'unknown')),
    confidence_pct INTEGER DEFAULT 0,
    fingerprint_method TEXT CHECK (fingerprint_method IN ('sip_domain', 'asn', 'user_agent', 'tls_cert')),
    number_type TEXT CHECK (number_type IN ('voip', 'mobile', 'landline', 'unknown')),
    identified_at TIMESTAMPTZ DEFAULT now()
);

-- 11. reports
CREATE TABLE reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id TEXT UNIQUE,
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    analyst_notes TEXT,
    report_data JSONB,
    pdf_url TEXT,
    json_url TEXT,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- 12. alerts
CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    alert_type TEXT CHECK (alert_type IN ('FRAUD', 'OSINT_HIT', 'PORT_EXPOSED', 'SPOOFING')),
    severity TEXT CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    message TEXT,
    metadata JSONB,
    is_read BOOLEAN DEFAULT false,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- REALTIME CONFIGURATION
ALTER PUBLICATION supabase_realtime ADD TABLE sessions, alerts, fraud_scores, behavioral_flags, packets;

-- PERFORMANCE INDEXES
CREATE INDEX idx_packets_session_id ON packets(session_id);
CREATE INDEX idx_sip_analysis_session_id ON sip_analysis(session_id);
CREATE INDEX idx_fraud_scores_session_id ON fraud_scores(session_id);
CREATE INDEX idx_alerts_unread ON alerts(is_read) WHERE is_read = false;
CREATE INDEX idx_sessions_risk_level ON sessions(risk_level);
CREATE INDEX idx_osint_results_target ON osint_results(target);

-- STORAGE BUCKETS
INSERT INTO storage.buckets (id, name, public) VALUES ('pcap-uploads', 'pcap-uploads', false) ON CONFLICT (id) DO NOTHING;
INSERT INTO storage.buckets (id, name, public) VALUES ('investigation-reports', 'investigation-reports', false) ON CONFLICT (id) DO NOTHING;
INSERT INTO storage.buckets (id, name, public) VALUES ('evidence-exports', 'evidence-exports', false) ON CONFLICT (id) DO NOTHING;

-- RLS POLICIES FOR STORAGE
-- Enable RLS on objects
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;

-- Allow authenticated users to upload to pcap-uploads
CREATE POLICY "Allow authenticated uploads to pcap-uploads"
ON storage.objects FOR INSERT
TO authenticated
WITH CHECK (bucket_id = 'pcap-uploads');

-- Allow authenticated users to read from investigation-reports
CREATE POLICY "Allow authenticated reads from investigation-reports"
ON storage.objects FOR SELECT
TO authenticated
USING (bucket_id = 'investigation-reports');
