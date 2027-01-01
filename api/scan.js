import { isIP } from 'node:net';
import { neon } from '@neondatabase/serverless';

const SUSPICIOUS_KEYWORDS = [
  'login', 'verify', 'update', 'secure', 'account',
  'bank', 'kyc', 'free', 'bonus', 'unlock', 'password'
];

function extractDomain(rawUrl) {
  let url = String(rawUrl || '').trim();
  if (!url) return null;
  if (!/^https?:\/\//i.test(url)) {
    url = 'http://' + url;
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  let domain = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!domain) return null;
  if (domain.startsWith('www.')) {
    domain = domain.slice(4);
  }
  return { url, protocol: parsed.protocol, domain };
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  if (!process.env.DATABASE_URL) {
    return res.status(500).json({ error: 'DATABASE_URL is not configured.' });
  }

  let body = req.body;
  if (typeof body === 'string') {
    try {
      body = JSON.parse(body);
    } catch {
      return res.status(400).json({ error: 'Invalid JSON body.' });
    }
  }

  const parsed = extractDomain(body?.url);
  if (!parsed) {
    return res.status(400).json({ error: 'Please enter a valid URL.' });
  }

  const { url, protocol, domain } = parsed;
  let score = 0;
  const hits = [];

  // Rule 1: Missing HTTPS
  if (protocol !== 'https:') {
    score += 20;
    hits.push({
      rule_name: 'no_https',
      points_added: 20,
      reason: 'URL uses HTTP instead of secure HTTPS.'
    });
  }

  // Rule 2 & 3: Direct IP address vs excessive subdomains
  if (isIP(domain) !== 0) {
    score += 30;
    hits.push({
      rule_name: 'ip_in_url',
      points_added: 30,
      reason: 'URL uses a direct IP address instead of a domain name.'
    });
  } else if (domain.split('.').length - 1 >= 3) {
    score += 15;
    hits.push({
      rule_name: 'many_subdomains',
      points_added: 15,
      reason: `Excessive subdomains detected in '${domain}'.`
    });
  }

  // Rule 4: '@' symbol hides real destination
  if (url.includes('@')) {
    score += 25;
    hits.push({
      rule_name: 'at_symbol',
      points_added: 25,
      reason: "URL contains '@' which can mask the real destination."
    });
  }

  // Rule 5: Very long URL
  if (url.length > 75) {
    score += 15;
    hits.push({
      rule_name: 'long_url',
      points_added: 15,
      reason: `URL length is ${url.length} characters (threshold: 75).`
    });
  }

  // Rule 6: Multiple hyphens in domain
  if ((domain.match(/-/g) || []).length >= 2) {
    score += 10;
    hits.push({
      rule_name: 'multiple_hyphens',
      points_added: 10,
      reason: 'Domain contains multiple hyphens.'
    });
  }

  // Rule 7: Suspicious phishing keywords
  const lowerUrl = url.toLowerCase();
  const matchedWords = SUSPICIOUS_KEYWORDS.filter((w) => lowerUrl.includes(w));
  if (matchedWords.length > 0) {
    const points = Math.min(matchedWords.length * 10, 25);
    score += points;
    hits.push({
      rule_name: 'suspicious_keywords',
      points_added: points,
      reason: `Contains suspicious keyword(s): ${matchedWords.join(', ')}.`
    });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);

    // Rule 8: Parameterized SQL lookup against known phishing domains
    const flaggedRows = await sql`
      SELECT domain_id, category, severity
      FROM flagged_domains
      WHERE domain = ${domain}
      LIMIT 1
    `;

    let flaggedDomainId = null;
    let threatCategory = 'Not Listed';

    if (flaggedRows.length > 0) {
      flaggedDomainId = flaggedRows[0].domain_id;
      threatCategory = flaggedRows[0].category;
      score += 60;
      hits.push({
        rule_name: 'known_flagged_domain',
        points_added: 60,
        reason: `Matched known phishing domain (${flaggedRows[0].category}, ${flaggedRows[0].severity} severity).`
      });
    }

    const riskScore = Math.min(score, 100);
    let verdict = 'Safe';
    if (riskScore >= 60) {
      verdict = 'Phishing';
    } else if (riskScore >= 30) {
      verdict = 'Suspicious';
    }

    const insertedScans = await sql`
      INSERT INTO url_scans (url, domain, risk_score, verdict, flagged_domain_id)
      VALUES (${url}, ${domain}, ${riskScore}, ${verdict}, ${flaggedDomainId})
      RETURNING scan_id, scanned_at
    `;
    const scan = insertedScans[0];

    for (const hit of hits) {
      await sql`
        INSERT INTO scan_rule_hits (scan_id, rule_name, points_added, reason)
        VALUES (${scan.scan_id}, ${hit.rule_name}, ${hit.points_added}, ${hit.reason})
      `;
    }

    return res.status(200).json({
      scan_id: scan.scan_id,
      url,
      domain,
      risk_score: riskScore,
      verdict,
      flagged_domain_id: flaggedDomainId,
      threat_category: threatCategory,
      reasons: hits.map((h) => h.reason),
      hits,
      scanned_at: scan.scanned_at
    });
  } catch (err) {
    console.error('Scan API error:', err);
    return res.status(500).json({ error: 'Database error while analyzing URL.' });
  }
}
