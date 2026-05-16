import { URLFeatures, AnalysisResult, FeatureScore } from '../types';

const SUSPICIOUS_WORDS = [
  'login', 'signin', 'sign-in', 'log-in', 'verify', 'verification',
  'update', 'secure', 'account', 'banking', 'confirm', 'password',
  'credential', 'suspend', 'restrict', 'unlock', 'alert', 'urgent',
  'expire', 'paypal', 'apple', 'microsoft', 'google', 'amazon',
  'netflix', 'facebook', 'instagram', 'whatsapp', 'telegram',
  'wallet', 'crypto', 'bitcoin', 'reward', 'winner', 'prize',
  'free', 'gift', 'bonus', 'offer', 'click', 'immediately',
  'action-required', 'limited', 'security', 'authenticate',
  'ebay', 'dropbox', 'icloud', 'wellsfargo', 'chase', 'citi'
];

const SUSPICIOUS_TLDS = [
  '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club',
  '.work', '.date', '.racing', '.win', '.bid', '.stream',
  '.download', '.loan', '.men', '.click', '.link', '.buzz',
  '.icu', '.monster', '.rest', '.hair', '.quest', '.beauty'
];

const SHORTENED_DOMAINS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
  'is.gd', 'buff.ly', 'rebrand.ly', 'bl.ink', 'short.io',
  'cutt.ly', 'rb.gy', 'tiny.cc'
];

function calculateEntropy(str: string): number {
  const freq: Record<string, number> = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  for (const key in freq) {
    const p = freq[key] / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

function extractDomain(url: string): string {
  try {
    let cleaned = url.trim();
    if (!cleaned.match(/^https?:\/\//i)) {
      cleaned = 'http://' + cleaned;
    }
    const urlObj = new URL(cleaned);
    return urlObj.hostname;
  } catch {
    const match = url.match(/(?:https?:\/\/)?([^\/\?#]+)/i);
    return match ? match[1] : url;
  }
}

function extractPath(url: string): string {
  try {
    let cleaned = url.trim();
    if (!cleaned.match(/^https?:\/\//i)) {
      cleaned = 'http://' + cleaned;
    }
    const urlObj = new URL(cleaned);
    return urlObj.pathname;
  } catch {
    return '';
  }
}

export function extractFeatures(url: string): URLFeatures {
  const lowerUrl = url.toLowerCase();
  const domain = extractDomain(url);
  const path = extractPath(url);

  const numDots = (url.match(/\./g) || []).length;
  const numHyphens = (url.match(/-/g) || []).length;
  const numSlashes = (url.match(/\//g) || []).length;
  const numDigits = (url.match(/\d/g) || []).length;
  const numSpecialChars = (url.match(/[^a-zA-Z0-9\.\-\/\:]/g) || []).length;
  const hasHTTPS = lowerUrl.startsWith('https://') || lowerUrl.startsWith('https');
  const hasIPAddress = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url);
  const hasAtSymbol = url.includes('@');
  const hasDoubleSlash = url.indexOf('//') !== url.indexOf('//');

  let suspiciousWordCount = 0;
  for (const word of SUSPICIOUS_WORDS) {
    if (lowerUrl.includes(word)) suspiciousWordCount++;
  }

  const hasSuspiciousTLD = SUSPICIOUS_TLDS.some(tld => lowerUrl.endsWith(tld));
  const hasShortenedURL = SHORTENED_DOMAINS.some(d => domain.includes(d));
  const hasEncodedChars = /%[0-9a-fA-F]{2}/.test(url);

  const subdomains = domain.split('.').length - 2;

  let numParams = 0;
  try {
    const cleaned = url.match(/^https?:\/\//i) ? url : 'http://' + url;
    const urlObj = new URL(cleaned);
    numParams = urlObj.searchParams.toString().split('&').filter(Boolean).length;
  } catch {
    numParams = (url.match(/[&?]/g) || []).length;
  }

  return {
    urlLength: url.length,
    numDots,
    numHyphens,
    numSlashes,
    numDigits,
    numSpecialChars,
    hasHTTPS,
    hasIPAddress,
    hasSuspiciousWords: suspiciousWordCount > 0,
    domainLength: domain.length,
    pathLength: path.length,
    numSubdomains: Math.max(0, subdomains),
    hasAtSymbol,
    hasDoubleSlash,
    hasSuspiciousTLD,
    entropy: calculateEntropy(domain),
    numParams,
    hasShortenedURL,
    hasEncodedChars,
    suspiciousWordCount,
  };
}

export function analyzeURL(url: string): AnalysisResult {
  const features = extractFeatures(url);
  const featureScores: FeatureScore[] = [];
  let totalScore = 0;
  let totalWeight = 0;

  // Feature: URL Length
  const urlLenScore = features.urlLength > 75 ? (features.urlLength > 120 ? 1.0 : 0.6) : 0.1;
  featureScores.push({
    name: 'URL Length',
    value: features.urlLength,
    weight: 0.08,
    contribution: urlLenScore * 0.08,
    status: urlLenScore > 0.6 ? 'danger' : urlLenScore > 0.3 ? 'warning' : 'safe',
  });
  totalScore += urlLenScore * 0.08;
  totalWeight += 0.08;

  // Feature: HTTPS
  const httpsScore = features.hasHTTPS ? 0.0 : 0.8;
  featureScores.push({
    name: 'HTTPS Protocol',
    value: features.hasHTTPS ? 1 : 0,
    weight: 0.1,
    contribution: httpsScore * 0.1,
    status: httpsScore > 0.5 ? 'danger' : 'safe',
  });
  totalScore += httpsScore * 0.1;
  totalWeight += 0.1;

  // Feature: IP Address
  const ipScore = features.hasIPAddress ? 1.0 : 0.0;
  featureScores.push({
    name: 'IP Address Usage',
    value: features.hasIPAddress ? 1 : 0,
    weight: 0.12,
    contribution: ipScore * 0.12,
    status: ipScore > 0 ? 'danger' : 'safe',
  });
  totalScore += ipScore * 0.12;
  totalWeight += 0.12;

  // Feature: Suspicious Words
  const suspWordScore = Math.min(features.suspiciousWordCount / 3, 1.0);
  featureScores.push({
    name: 'Suspicious Keywords',
    value: features.suspiciousWordCount,
    weight: 0.12,
    contribution: suspWordScore * 0.12,
    status: suspWordScore > 0.6 ? 'danger' : suspWordScore > 0.2 ? 'warning' : 'safe',
  });
  totalScore += suspWordScore * 0.12;
  totalWeight += 0.12;

  // Feature: Dots count
  const dotsScore = features.numDots > 4 ? 0.9 : features.numDots > 2 ? 0.4 : 0.05;
  featureScores.push({
    name: 'Dot Count',
    value: features.numDots,
    weight: 0.06,
    contribution: dotsScore * 0.06,
    status: dotsScore > 0.6 ? 'danger' : dotsScore > 0.3 ? 'warning' : 'safe',
  });
  totalScore += dotsScore * 0.06;
  totalWeight += 0.06;

  // Feature: Hyphens
  const hyphenScore = features.numHyphens > 3 ? 0.8 : features.numHyphens > 1 ? 0.4 : 0.05;
  featureScores.push({
    name: 'Hyphen Count',
    value: features.numHyphens,
    weight: 0.06,
    contribution: hyphenScore * 0.06,
    status: hyphenScore > 0.6 ? 'danger' : hyphenScore > 0.3 ? 'warning' : 'safe',
  });
  totalScore += hyphenScore * 0.06;
  totalWeight += 0.06;

  // Feature: Special Characters
  const specialScore = features.numSpecialChars > 5 ? 0.9 : features.numSpecialChars > 2 ? 0.5 : 0.05;
  featureScores.push({
    name: 'Special Characters',
    value: features.numSpecialChars,
    weight: 0.07,
    contribution: specialScore * 0.07,
    status: specialScore > 0.6 ? 'danger' : specialScore > 0.3 ? 'warning' : 'safe',
  });
  totalScore += specialScore * 0.07;
  totalWeight += 0.07;

  // Feature: Subdomains
  const subScore = features.numSubdomains > 3 ? 1.0 : features.numSubdomains > 1 ? 0.5 : 0.05;
  featureScores.push({
    name: 'Subdomain Count',
    value: features.numSubdomains,
    weight: 0.08,
    contribution: subScore * 0.08,
    status: subScore > 0.6 ? 'danger' : subScore > 0.3 ? 'warning' : 'safe',
  });
  totalScore += subScore * 0.08;
  totalWeight += 0.08;

  // Feature: Suspicious TLD
  const tldScore = features.hasSuspiciousTLD ? 0.9 : 0.0;
  featureScores.push({
    name: 'Suspicious TLD',
    value: features.hasSuspiciousTLD ? 1 : 0,
    weight: 0.1,
    contribution: tldScore * 0.1,
    status: tldScore > 0 ? 'danger' : 'safe',
  });
  totalScore += tldScore * 0.1;
  totalWeight += 0.1;

  // Feature: Domain Entropy
  const entropyScore = features.entropy > 4.0 ? 0.8 : features.entropy > 3.0 ? 0.4 : 0.05;
  featureScores.push({
    name: 'Domain Entropy',
    value: features.entropy,
    weight: 0.07,
    contribution: entropyScore * 0.07,
    status: entropyScore > 0.6 ? 'danger' : entropyScore > 0.3 ? 'warning' : 'safe',
  });
  totalScore += entropyScore * 0.07;
  totalWeight += 0.07;

  // Feature: @ Symbol
  const atScore = features.hasAtSymbol ? 1.0 : 0.0;
  featureScores.push({
    name: '@ Symbol',
    value: features.hasAtSymbol ? 1 : 0,
    weight: 0.06,
    contribution: atScore * 0.06,
    status: atScore > 0 ? 'danger' : 'safe',
  });
  totalScore += atScore * 0.06;
  totalWeight += 0.06;

  // Feature: Shortened URL
  const shortenedScore = features.hasShortenedURL ? 0.7 : 0.0;
  featureScores.push({
    name: 'URL Shortener',
    value: features.hasShortenedURL ? 1 : 0,
    weight: 0.04,
    contribution: shortenedScore * 0.04,
    status: shortenedScore > 0 ? 'warning' : 'safe',
  });
  totalScore += shortenedScore * 0.04;
  totalWeight += 0.04;

  // Feature: Encoded Characters
  const encodedScore = features.hasEncodedChars ? 0.6 : 0.0;
  featureScores.push({
    name: 'Encoded Characters',
    value: features.hasEncodedChars ? 1 : 0,
    weight: 0.04,
    contribution: encodedScore * 0.04,
    status: encodedScore > 0 ? 'warning' : 'safe',
  });
  totalScore += encodedScore * 0.04;
  totalWeight += 0.04;

  const riskScore = Math.round((totalScore / totalWeight) * 100);
  const isPhishing = riskScore > 45;
  const confidence = Math.min(98, Math.max(55, 50 + riskScore * 0.5 + Math.random() * 5));

  let riskLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  if (riskScore <= 25) riskLevel = 'Low';
  else if (riskScore <= 50) riskLevel = 'Medium';
  else if (riskScore <= 75) riskLevel = 'High';
  else riskLevel = 'Critical';

  const details: string[] = [];
  if (!features.hasHTTPS) details.push('⚠️ No HTTPS encryption detected');
  if (features.hasIPAddress) details.push('🚨 URL uses IP address instead of domain name');
  if (features.hasSuspiciousWords) details.push(`⚠️ ${features.suspiciousWordCount} suspicious keyword(s) found`);
  if (features.hasSuspiciousTLD) details.push('🚨 Suspicious top-level domain detected');
  if (features.urlLength > 75) details.push('⚠️ Unusually long URL detected');
  if (features.numSubdomains > 2) details.push('⚠️ Excessive subdomains detected');
  if (features.hasAtSymbol) details.push('🚨 @ symbol found in URL (potential redirect)');
  if (features.hasShortenedURL) details.push('⚠️ URL shortener service detected');
  if (features.hasEncodedChars) details.push('⚠️ Encoded characters detected in URL');
  if (features.numHyphens > 3) details.push('⚠️ Excessive hyphens in domain');
  if (features.entropy > 4.0) details.push('⚠️ High entropy in domain name (random-looking)');
  if (details.length === 0) details.push('✅ No major red flags detected');

  return {
    url,
    isPhishing,
    confidence: Math.round(confidence * 10) / 10,
    riskScore,
    features,
    featureScores,
    timestamp: new Date(),
    riskLevel,
    details,
  };
}

// Sample dataset for visualization
export const sampleDataset = [
  { url: 'https://www.google.com', label: 'Safe', risk: 5 },
  { url: 'https://www.github.com', label: 'Safe', risk: 3 },
  { url: 'https://www.stackoverflow.com', label: 'Safe', risk: 4 },
  { url: 'https://www.amazon.com', label: 'Safe', risk: 8 },
  { url: 'https://www.microsoft.com', label: 'Safe', risk: 3 },
  { url: 'https://www.apple.com', label: 'Safe', risk: 4 },
  { url: 'https://www.netflix.com', label: 'Safe', risk: 5 },
  { url: 'https://www.linkedin.com', label: 'Safe', risk: 6 },
  { url: 'http://secure-paypal-login.xyz/verify', label: 'Phishing', risk: 92 },
  { url: 'http://192.168.1.1/login/update-account', label: 'Phishing', risk: 88 },
  { url: 'http://google-verify.security-check.tk/signin', label: 'Phishing', risk: 95 },
  { url: 'http://free-gift-winner-2024.ml/claim', label: 'Phishing', risk: 91 },
  { url: 'http://amaz0n-security.confirm-now.ga', label: 'Phishing', risk: 94 },
  { url: 'http://apple-id-verify.login-secure.cf/auth', label: 'Phishing', risk: 96 },
  { url: 'http://netflix-update.account-verify.gq', label: 'Phishing', risk: 90 },
  { url: 'http://microsoft-alert.urgent-action.xyz', label: 'Phishing', risk: 87 },
  { url: 'https://docs.python.org', label: 'Safe', risk: 7 },
  { url: 'https://www.wikipedia.org', label: 'Safe', risk: 4 },
  { url: 'http://banking-login-secure.tk/wellsfargo', label: 'Phishing', risk: 93 },
  { url: 'http://facebook.com.verify.account.ml', label: 'Phishing', risk: 89 },
  { url: 'https://www.reddit.com', label: 'Safe', risk: 5 },
  { url: 'https://www.twitch.tv', label: 'Safe', risk: 6 },
  { url: 'http://instagram-verify@login.ga/secure', label: 'Phishing', risk: 97 },
  { url: 'http://crypto-wallet-reward.xyz/claim-now', label: 'Phishing', risk: 91 },
];
