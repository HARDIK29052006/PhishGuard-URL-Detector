# PhishGuard AI — Rule-Based & PostgreSQL Phishing Detection

A full-stack phishing URL analyzer built with **React, Vite, TypeScript, Vercel Serverless Functions, and Neon PostgreSQL**. Every submitted URL is evaluated using deterministic rule-based checks and parameterized SQL lookups, then persisted for live analytics.

**Live Demo:** https://phishingdetection-six.vercel.app/

## Features

- **Rule-Based URL Risk Scoring:** Checks HTTPS usage, raw IP hosts, excessive subdomains, `@` masking symbols, URL length (`> 75` chars), multiple hyphens, and suspicious keywords.
- **Database Threat Lookup:** Matches extracted domains against the `flagged_domains` table using parameterized queries to prevent SQL injection.
- **Persistent Scan History:** Stores every scan and individual rule hit in normalized PostgreSQL tables hosted on Neon.
- **Live SQL Analytics Dashboard:**
  - **Recent Scans:** `LEFT JOIN` + `COALESCE` to combine `url_scans` with known threat categories (`Not Listed` fallback).
  - **Verdict Summary:** `GROUP BY` + `COUNT` + `AVG` for risk score distribution.
  - **Top Triggered Rules:** `GROUP BY` + `SUM` across `scan_rule_hits`.
  - **Repeat High-Risk Domains:** `GROUP BY` + `HAVING` filtering domains scanned 2+ times with max risk `>= 60`.

## Tech Stack

- **Frontend:** React 19, Vite, TypeScript, Tailwind CSS
- **Backend API:** Vercel Serverless Functions (`api/scan.js`, `api/stats.js`)
- **Database:** PostgreSQL (Neon) via `@neondatabase/serverless`

## Database Schema

Located in [`database/schema.sql`](database/schema.sql) and [`database/queries.sql`](database/queries.sql):

| Table | Purpose |
| :--- | :--- |
| `flagged_domains` | Master list of known phishing domains, categories, and severities |
| `url_scans` | Stores scanned URLs, risk scores (`0–100`), verdicts, and optional FK to `flagged_domains` (`ON DELETE SET NULL`) |
| `scan_rule_hits` | Tracks individual rules triggered per scan linked to `url_scans` (`ON DELETE CASCADE`) |

## API Endpoints

- `POST /api/scan` — Validates input URL, runs rule-based checks + `flagged_domains` lookup, inserts into `url_scans` and `scan_rule_hits`, and returns the verdict breakdown.
- `GET /api/stats` — Executes aggregate SQL queries and returns `recentScans`, `verdictSummary`, `topRules`, and `repeatHighRiskDomains`.

## Environment Setup

1. Run `database/schema.sql` in a PostgreSQL database (e.g., Neon).
2. Add `DATABASE_URL` as an environment variable in Vercel (never commit credentials to the repository).
3. Deploy via Vercel connected to this GitHub repository.

## Quick Test URLs

- `https://google.com` → `Safe` (`0/100`)
- `http://secure-login-verify.example/login` → `Phishing` (`100/100`, matches `Fake Login` in `flagged_domains`)

*Educational project — do not enter sensitive credentials on unknown links.*
