-- 1. Master table: Known phishing domains
CREATE TABLE IF NOT EXISTS flagged_domains (
    domain_id SERIAL PRIMARY KEY,
    domain VARCHAR(255) UNIQUE NOT NULL,
    category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Main table: Every URL scan result
CREATE TABLE IF NOT EXISTS url_scans (
    scan_id SERIAL PRIMARY KEY,
    url TEXT NOT NULL,
    domain VARCHAR(255) NOT NULL,
    risk_score INT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    verdict VARCHAR(20) NOT NULL CHECK (verdict IN ('Safe', 'Suspicious', 'Phishing')),
    flagged_domain_id INT REFERENCES flagged_domains(domain_id) ON DELETE SET NULL,
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. Detail table: Individual rules triggered per scan (1-to-Many)
CREATE TABLE IF NOT EXISTS scan_rule_hits (
    hit_id SERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES url_scans(scan_id) ON DELETE CASCADE,
    rule_name VARCHAR(100) NOT NULL,
    points_added INT NOT NULL CHECK (points_added > 0),
    reason TEXT NOT NULL
);

-- Indexes for faster lookup
CREATE INDEX IF NOT EXISTS idx_url_scans_domain ON url_scans(domain);
CREATE INDEX IF NOT EXISTS idx_flagged_domains_domain ON flagged_domains(domain);

-- Sample safe fictional phishing domains for testing
INSERT INTO flagged_domains (domain, category, severity) VALUES
    ('secure-login-verify.example', 'Fake Login', 'High'),
    ('kyc-update-alert.example', 'Banking Phish', 'Critical'),
    ('free-gift-winner.example', 'Lottery Scam', 'Medium'),
    ('account-unlock-now.example', 'Credential Theft', 'High')
ON CONFLICT (domain) DO NOTHING;
