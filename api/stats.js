import { neon } from '@neondatabase/serverless';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed. Use GET.' });
  }

  if (!process.env.DATABASE_URL) {
    return res.status(500).json({ error: 'DATABASE_URL is not configured.' });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);

    // 1. Recent scans with matched domain category (LEFT JOIN + COALESCE)
    const recentScans = await sql`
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
      LIMIT 10
    `;

    // 2. Verdict summary (GROUP BY + COUNT + AVG)
    const verdictSummary = await sql`
      SELECT
        verdict,
        COUNT(*)::int AS total_scans,
        ROUND(AVG(risk_score), 1)::float AS avg_risk_score
      FROM url_scans
      GROUP BY verdict
      ORDER BY total_scans DESC
    `;

    // 3. Most triggered phishing rules (GROUP BY + SUM)
    const topRules = await sql`
      SELECT
        rule_name,
        COUNT(*)::int AS times_triggered,
        SUM(points_added)::int AS total_points
      FROM scan_rule_hits
      GROUP BY rule_name
      ORDER BY times_triggered DESC
    `;

    // 4. Repeat high-risk domains (GROUP BY + HAVING)
    const repeatHighRiskDomains = await sql`
      SELECT
        domain,
        COUNT(*)::int AS scan_count,
        MAX(risk_score)::int AS max_risk
      FROM url_scans
      GROUP BY domain
      HAVING COUNT(*) >= 2 AND MAX(risk_score) >= 60
      ORDER BY max_risk DESC
    `;

    return res.status(200).json({
      recentScans,
      verdictSummary,
      topRules,
      repeatHighRiskDomains
    });
  } catch (err) {
    console.error('Stats API error:', err);
    return res.status(500).json({ error: 'Database error while fetching stats.' });
  }
}
