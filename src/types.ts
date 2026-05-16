export interface URLFeatures {
  urlLength: number;
  numDots: number;
  numHyphens: number;
  numSlashes: number;
  numDigits: number;
  numSpecialChars: number;
  hasHTTPS: boolean;
  hasIPAddress: boolean;
  hasSuspiciousWords: boolean;
  domainLength: number;
  pathLength: number;
  numSubdomains: number;
  hasAtSymbol: boolean;
  hasDoubleSlash: boolean;
  hasSuspiciousTLD: boolean;
  entropy: number;
  numParams: number;
  hasShortenedURL: boolean;
  hasEncodedChars: boolean;
  suspiciousWordCount: number;
}

export interface AnalysisResult {
  url: string;
  isPhishing: boolean;
  confidence: number;
  riskScore: number;
  features: URLFeatures;
  featureScores: FeatureScore[];
  timestamp: Date;
  riskLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  details: string[];
}

export interface FeatureScore {
  name: string;
  value: number;
  weight: number;
  contribution: number;
  status: 'safe' | 'warning' | 'danger';
}

export interface ScanHistory {
  id: string;
  url: string;
  result: AnalysisResult;
  timestamp: Date;
}

export interface DashboardStats {
  totalScans: number;
  phishingDetected: number;
  safeUrls: number;
  avgConfidence: number;
}
