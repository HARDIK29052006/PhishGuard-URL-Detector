-- 1. Recent scans with matched domain category (LEFT JOIN + COALESCE)
SELECT
    s.scan_id,
    s.url,
    s.domain,
    s.risk_score,
    s.verdict,
    COALESCE(f.category, 'Not Listed') AS threat_category,
    s.scanned_at
FROM url_scans s
LEFT JOIN flagged_domains f ON s.flagged_domain_id = f.domain_id
ORDER BY s.scanned_at DESC
LIMIT 10;

-- 2. Verdict summary (GROUP BY + COUNT + AVG)
SELECT
    verdict,
    COUNT(*)::int AS total_scans,
    ROUND(AVG(risk_score), 1)::float AS avg_risk_score
FROM url_scans
GROUP BY verdict
ORDER BY total_scans DESC;

-- 3. Most triggered phishing rules (GROUP BY + SUM)
SELECT
    rule_name,
    COUNT(*)::int AS times_triggered,
    SUM(points_added)::int AS total_points
FROM scan_rule_hits
GROUP BY rule_name
ORDER BY times_triggered DESC;

-- 4. Repeat high-risk domains (GROUP BY + HAVING)
SELECT
    domain,
    COUNT(*)::int AS scan_count,
    MAX(risk_score)::int AS max_risk
FROM url_scans
GROUP BY domain
HAVING COUNT(*) >= 2 AND MAX(risk_score) >= 60
ORDER BY max_risk DESC;
