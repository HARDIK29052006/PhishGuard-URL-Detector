import { useState, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Search, Shield, ShieldAlert, ShieldCheck, AlertTriangle,
  CheckCircle, XCircle, Loader2, Link2, Copy, RotateCcw,
  ChevronDown, ChevronUp, Zap, Eye, Globe
} from 'lucide-react';
import { AnalysisResult, ScanHistory } from '../types';
import { analyzeURL } from '../engine/phishingDetector';

interface URLScannerProps {
  onScanComplete: (result: ScanHistory) => void;
}

export default function URLScanner({ onScanComplete }: URLScannerProps) {
  const [url, setUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [showDetails, setShowDetails] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const exampleURLs = [
    { url: 'https://www.google.com', label: 'Safe - Google' },
    { url: 'http://secure-paypal-login.xyz/verify', label: 'Phishing Example' },
    { url: 'https://github.com/features', label: 'Safe - GitHub' },
    { url: 'http://192.168.1.1/login/update-account', label: 'Suspicious IP' },
    { url: 'http://google-verify.security-check.tk/signin', label: 'Phishing - Fake Google' },
    { url: 'https://www.wikipedia.org', label: 'Safe - Wikipedia' },
  ];

  const handleScan = async () => {
    if (!url.trim()) return;
    setIsScanning(true);
    setResult(null);
    setShowDetails(false);

    // Simulate network delay for realism
    await new Promise((resolve) => setTimeout(resolve, 1500 + Math.random() * 1000));

    const analysisResult = analyzeURL(url.trim());
    setResult(analysisResult);
    setIsScanning(false);

    onScanComplete({
      id: Date.now().toString(),
      url: url.trim(),
      result: analysisResult,
      timestamp: new Date(),
    });
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleScan();
  };

  const resetScan = () => {
    setUrl('');
    setResult(null);
    setShowDetails(false);
    inputRef.current?.focus();
  };

  const getRiskColor = (level: string) => {
    switch (level) {
      case 'Low': return 'text-success-400';
      case 'Medium': return 'text-warning-400';
      case 'High': return 'text-orange-400';
      case 'Critical': return 'text-danger-400';
      default: return 'text-dark-400';
    }
  };

  const getRiskBg = (level: string) => {
    switch (level) {
      case 'Low': return 'from-success-500/20 to-success-500/5';
      case 'Medium': return 'from-warning-500/20 to-warning-500/5';
      case 'High': return 'from-orange-500/20 to-orange-500/5';
      case 'Critical': return 'from-danger-500/20 to-danger-500/5';
      default: return 'from-dark-700/20 to-dark-700/5';
    }
  };

  return (
    <div className="space-y-8">
      {/* Scanner Input */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
        className="text-center space-y-6"
      >
        <div className="space-y-3">
          <h2 className="text-3xl sm:text-4xl font-bold">
            <span className="gradient-text">Detect Phishing</span>
            <span className="text-white"> Websites</span>
          </h2>
          <p className="text-dark-400 max-w-xl mx-auto">
            Enter any URL below to analyze it with our AI-powered phishing detection engine.
            Get instant results with detailed threat analysis.
          </p>
        </div>

        <div className="max-w-2xl mx-auto">
          <div className={`relative group ${isScanning ? 'animate-pulse-glow' : ''}`}>
            <div className="absolute inset-0 bg-gradient-to-r from-primary-500/20 to-cyan-500/20 rounded-2xl blur-xl opacity-0 group-focus-within:opacity-100 transition-opacity duration-500" />
            <div className="relative flex items-center gap-2 glass-card rounded-2xl p-2">
              <div className="flex items-center gap-2 pl-4">
                {isScanning ? (
                  <Loader2 className="w-5 h-5 text-primary-400 animate-spin" />
                ) : (
                  <Globe className="w-5 h-5 text-dark-500" />
                )}
              </div>
              <input
                ref={inputRef}
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder="Enter URL to scan (e.g., https://example.com)"
                className="flex-1 bg-transparent text-white placeholder-dark-500 outline-none py-3 px-2 text-sm sm:text-base"
                disabled={isScanning}
              />
              {url && !isScanning && (
                <button
                  onClick={resetScan}
                  className="p-2 text-dark-500 hover:text-dark-300 transition-colors"
                >
                  <RotateCcw className="w-4 h-4" />
                </button>
              )}
              <button
                onClick={handleScan}
                disabled={!url.trim() || isScanning}
                className="flex items-center gap-2 bg-gradient-to-r from-primary-600 to-primary-500 hover:from-primary-500 hover:to-primary-400 disabled:from-dark-700 disabled:to-dark-600 text-white px-6 py-3 rounded-xl font-medium text-sm transition-all duration-300 disabled:cursor-not-allowed"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span className="hidden sm:inline">Scanning...</span>
                  </>
                ) : (
                  <>
                    <Search className="w-4 h-4" />
                    <span className="hidden sm:inline">Scan URL</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Example URLs */}
        <div className="max-w-2xl mx-auto">
          <p className="text-xs text-dark-500 mb-2">Try these examples:</p>
          <div className="flex flex-wrap justify-center gap-2">
            {exampleURLs.map((ex, idx) => (
              <button
                key={idx}
                onClick={() => {
                  setUrl(ex.url);
                  setResult(null);
                }}
                className="px-3 py-1.5 rounded-lg text-xs glass-card hover:border-primary-500/50 transition-all text-dark-400 hover:text-dark-200"
              >
                {ex.label}
              </button>
            ))}
          </div>
        </div>
      </motion.div>

      {/* Scanning Animation */}
      <AnimatePresence>
        {isScanning && (
          <motion.div
            initial={{ opacity: 0, scale: 0.9 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.9 }}
            className="max-w-2xl mx-auto"
          >
            <div className="glass-card rounded-2xl p-8 text-center space-y-4">
              <div className="relative w-20 h-20 mx-auto">
                <div className="absolute inset-0 rounded-full border-2 border-primary-500/30 animate-ping" />
                <div className="absolute inset-2 rounded-full border-2 border-cyan-500/30 animate-ping" style={{ animationDelay: '0.5s' }} />
                <div className="absolute inset-4 rounded-full bg-gradient-to-br from-primary-600 to-cyan-600 flex items-center justify-center">
                  <Shield className="w-6 h-6 text-white animate-pulse" />
                </div>
              </div>
              <div>
                <p className="text-white font-medium">Analyzing URL...</p>
                <p className="text-dark-400 text-sm mt-1">Extracting features and running AI model</p>
              </div>
              <div className="flex justify-center gap-6 text-xs text-dark-500">
                <span className="flex items-center gap-1"><Zap className="w-3 h-3 text-warning-400" /> Feature Extraction</span>
                <span className="flex items-center gap-1"><Eye className="w-3 h-3 text-primary-400" /> Pattern Analysis</span>
                <span className="flex items-center gap-1"><Shield className="w-3 h-3 text-cyan-400" /> Threat Assessment</span>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Results */}
      <AnimatePresence>
        {result && !isScanning && (
          <motion.div
            initial={{ opacity: 0, y: 30 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, ease: 'easeOut' }}
            className="max-w-3xl mx-auto space-y-6"
          >
            {/* Main Result Card */}
            <div className={`glass-card rounded-2xl overflow-hidden`}>
              <div className={`bg-gradient-to-r ${getRiskBg(result.riskLevel)} p-6 sm:p-8`}>
                <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                  <div className="flex items-center gap-4">
                    <div className={`w-16 h-16 rounded-2xl flex items-center justify-center ${
                      result.isPhishing
                        ? 'bg-danger-500/20 border border-danger-500/30'
                        : 'bg-success-500/20 border border-success-500/30'
                    }`}>
                      {result.isPhishing ? (
                        <ShieldAlert className="w-8 h-8 text-danger-400" />
                      ) : (
                        <ShieldCheck className="w-8 h-8 text-success-400" />
                      )}
                    </div>
                    <div>
                      <h3 className={`text-2xl font-bold ${result.isPhishing ? 'text-danger-400' : 'text-success-400'}`}>
                        {result.isPhishing ? 'Phishing Detected!' : 'Website is Safe'}
                      </h3>
                      <p className="text-dark-400 text-sm mt-1 flex items-center gap-2">
                        <Link2 className="w-3 h-3" />
                        <span className="truncate max-w-xs">{result.url}</span>
                        <button
                          onClick={() => navigator.clipboard?.writeText(result.url)}
                          className="text-dark-500 hover:text-dark-300"
                        >
                          <Copy className="w-3 h-3" />
                        </button>
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-4">
                    <div className="text-center">
                      <p className="text-xs text-dark-500 uppercase tracking-wider">Risk Level</p>
                      <p className={`text-lg font-bold ${getRiskColor(result.riskLevel)}`}>{result.riskLevel}</p>
                    </div>
                    <div className="text-center">
                      <p className="text-xs text-dark-500 uppercase tracking-wider">Confidence</p>
                      <p className="text-lg font-bold text-white">{result.confidence}%</p>
                    </div>
                  </div>
                </div>

                {/* Risk Score Bar */}
                <div className="mt-6">
                  <div className="flex justify-between text-xs text-dark-400 mb-2">
                    <span>Risk Score</span>
                    <span>{result.riskScore}/100</span>
                  </div>
                  <div className="h-3 bg-dark-800 rounded-full overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${result.riskScore}%` }}
                      transition={{ duration: 1, ease: 'easeOut' }}
                      className={`h-full rounded-full ${
                        result.riskScore <= 25
                          ? 'bg-gradient-to-r from-success-500 to-success-400'
                          : result.riskScore <= 50
                          ? 'bg-gradient-to-r from-warning-500 to-warning-400'
                          : result.riskScore <= 75
                          ? 'bg-gradient-to-r from-orange-500 to-orange-400'
                          : 'bg-gradient-to-r from-danger-500 to-danger-400'
                      }`}
                    />
                  </div>
                </div>
              </div>

              {/* Warnings/Details */}
              <div className="p-6 space-y-3">
                <h4 className="text-sm font-medium text-dark-300 uppercase tracking-wider">Analysis Details</h4>
                <div className="space-y-2">
                  {result.details.map((detail, idx) => (
                    <motion.div
                      key={idx}
                      initial={{ opacity: 0, x: -10 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ delay: idx * 0.1 }}
                      className="flex items-start gap-2 text-sm text-dark-300"
                    >
                      <span>{detail}</span>
                    </motion.div>
                  ))}
                </div>
              </div>
            </div>

            {/* Feature Breakdown Toggle */}
            <button
              onClick={() => setShowDetails(!showDetails)}
              className="w-full glass-card rounded-xl p-4 flex items-center justify-between hover:border-primary-500/30 transition-all"
            >
              <span className="text-sm font-medium text-dark-300">Feature Breakdown & Analysis</span>
              {showDetails ? (
                <ChevronUp className="w-5 h-5 text-dark-400" />
              ) : (
                <ChevronDown className="w-5 h-5 text-dark-400" />
              )}
            </button>

            {/* Feature Details */}
            <AnimatePresence>
              {showDetails && (
                <motion.div
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: 'auto' }}
                  exit={{ opacity: 0, height: 0 }}
                  className="overflow-hidden"
                >
                  <div className="glass-card rounded-2xl p-6">
                    <h4 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4">Feature Scores</h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {result.featureScores.map((fs, idx) => (
                        <motion.div
                          key={idx}
                          initial={{ opacity: 0, y: 10 }}
                          animate={{ opacity: 1, y: 0 }}
                          transition={{ delay: idx * 0.05 }}
                          className="flex items-center justify-between p-3 rounded-lg bg-dark-800/50"
                        >
                          <div className="flex items-center gap-2">
                            {fs.status === 'safe' && <CheckCircle className="w-4 h-4 text-success-400" />}
                            {fs.status === 'warning' && <AlertTriangle className="w-4 h-4 text-warning-400" />}
                            {fs.status === 'danger' && <XCircle className="w-4 h-4 text-danger-400" />}
                            <span className="text-sm text-dark-300">{fs.name}</span>
                          </div>
                          <div className="flex items-center gap-3">
                            <span className="text-xs text-dark-500">Value: {typeof fs.value === 'number' ? (Number.isInteger(fs.value) ? fs.value : fs.value.toFixed(2)) : fs.value}</span>
                            <div className="w-16 h-1.5 bg-dark-700 rounded-full overflow-hidden">
                              <div
                                className={`h-full rounded-full ${
                                  fs.status === 'safe' ? 'bg-success-400' : fs.status === 'warning' ? 'bg-warning-400' : 'bg-danger-400'
                                }`}
                                style={{ width: `${Math.min(fs.contribution / fs.weight * 100, 100)}%` }}
                              />
                            </div>
                          </div>
                        </motion.div>
                      ))}
                    </div>

                    {/* Raw Features */}
                    <div className="mt-6">
                      <h4 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-3">Extracted Features</h4>
                      <div className="bg-dark-900 rounded-xl p-4 overflow-x-auto">
                        <pre className="text-xs text-dark-400 font-mono">
                          {JSON.stringify(result.features, null, 2)}
                        </pre>
                      </div>
                    </div>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
