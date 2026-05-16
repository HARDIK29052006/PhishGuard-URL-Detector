import { motion } from 'framer-motion';
import {
  Shield, Search, Cpu, BarChart3, AlertTriangle,
  CheckCircle, Link2, Lock, Globe, Fingerprint,
  Layers, Zap, Eye, Brain, Database, ArrowRight
} from 'lucide-react';

export default function HowItWorks() {
  const containerVariants = {
    hidden: { opacity: 0 },
    show: { opacity: 1, transition: { staggerChildren: 0.1 } },
  };

  const itemVariants = {
    hidden: { opacity: 0, y: 20 },
    show: { opacity: 1, y: 0 },
  };

  const steps = [
    {
      icon: Link2,
      title: 'URL Input',
      description: 'Enter the URL you want to analyze. Our system accepts any valid URL format.',
      color: 'from-blue-500 to-blue-600',
    },
    {
      icon: Cpu,
      title: 'Feature Extraction',
      description: '13+ features are extracted from the URL including length, entropy, special characters, and more.',
      color: 'from-primary-500 to-primary-600',
    },
    {
      icon: Brain,
      title: 'AI Analysis',
      description: 'Our weighted scoring model analyzes each feature against known phishing patterns.',
      color: 'from-cyan-500 to-cyan-600',
    },
    {
      icon: Shield,
      title: 'Threat Assessment',
      description: 'A comprehensive risk score and confidence level are generated with detailed explanations.',
      color: 'from-success-500 to-success-600',
    },
  ];

  const features = [
    { icon: Globe, name: 'URL Length Analysis', desc: 'Phishing URLs tend to be longer to hide suspicious elements' },
    { icon: Lock, name: 'HTTPS Detection', desc: 'Checks for secure protocol usage' },
    { icon: Fingerprint, name: 'IP Address Detection', desc: 'Identifies URLs using raw IP addresses instead of domains' },
    { icon: Search, name: 'Suspicious Keywords', desc: 'Scans for 40+ phishing-related keywords like login, verify, secure' },
    { icon: Layers, name: 'Subdomain Analysis', desc: 'Excessive subdomains are a common phishing tactic' },
    { icon: BarChart3, name: 'Domain Entropy', desc: 'Measures randomness in domain names (random = suspicious)' },
    { icon: AlertTriangle, name: 'Suspicious TLDs', desc: 'Detects high-risk top-level domains (.tk, .ml, .ga, etc.)' },
    { icon: Eye, name: 'URL Shortener Detection', desc: 'Identifies use of URL shortening services to hide real URLs' },
    { icon: Zap, name: '@ Symbol Detection', desc: 'The @ symbol in URLs can redirect to malicious sites' },
    { icon: Database, name: 'Encoded Character Detection', desc: 'Finds percent-encoded characters used to obfuscate URLs' },
  ];

  return (
    <motion.div
      variants={containerVariants}
      initial="hidden"
      animate="show"
      className="space-y-12"
    >
      {/* Hero */}
      <motion.div variants={itemVariants} className="text-center space-y-4">
        <div className="w-20 h-20 rounded-2xl bg-gradient-to-br from-primary-500 to-cyan-500 flex items-center justify-center mx-auto">
          <Shield className="w-10 h-10 text-white" />
        </div>
        <h2 className="text-3xl font-bold text-white">How PhishGuard AI Works</h2>
        <p className="text-dark-400 max-w-2xl mx-auto">
          Our AI-powered phishing detection system uses advanced feature extraction and weighted scoring
          to identify malicious websites with high accuracy. Here's how it works under the hood.
        </p>
      </motion.div>

      {/* Process Steps */}
      <motion.div variants={itemVariants}>
        <h3 className="text-lg font-bold text-white mb-6 text-center">Detection Pipeline</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {steps.map((step, idx) => (
            <motion.div
              key={idx}
              variants={itemVariants}
              className="glass-card rounded-2xl p-6 text-center relative group hover:border-primary-500/30 transition-all"
            >
              {idx < steps.length - 1 && (
                <div className="hidden lg:block absolute top-1/2 -right-2 z-10">
                  <ArrowRight className="w-4 h-4 text-dark-600" />
                </div>
              )}
              <div className={`w-14 h-14 rounded-xl bg-gradient-to-br ${step.color} flex items-center justify-center mx-auto mb-4 group-hover:scale-110 transition-transform`}>
                <step.icon className="w-7 h-7 text-white" />
              </div>
              <div className="w-8 h-8 rounded-full bg-dark-800 border border-dark-700 flex items-center justify-center mx-auto mb-3 text-sm font-bold text-primary-400">
                {idx + 1}
              </div>
              <h4 className="text-white font-semibold mb-2">{step.title}</h4>
              <p className="text-dark-400 text-sm">{step.description}</p>
            </motion.div>
          ))}
        </div>
      </motion.div>

      {/* Features Analyzed */}
      <motion.div variants={itemVariants}>
        <h3 className="text-lg font-bold text-white mb-6 text-center">Features We Analyze</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {features.map((feature, idx) => (
            <motion.div
              key={idx}
              variants={itemVariants}
              className="glass-card rounded-xl p-4 flex items-start gap-4 hover:border-primary-500/20 transition-all"
            >
              <div className="w-10 h-10 rounded-lg bg-primary-500/10 border border-primary-500/20 flex items-center justify-center flex-shrink-0">
                <feature.icon className="w-5 h-5 text-primary-400" />
              </div>
              <div>
                <h4 className="text-sm font-semibold text-white">{feature.name}</h4>
                <p className="text-xs text-dark-400 mt-1">{feature.desc}</p>
              </div>
            </motion.div>
          ))}
        </div>
      </motion.div>

      {/* Scoring System */}
      <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6 sm:p-8">
        <h3 className="text-lg font-bold text-white mb-6 flex items-center gap-2">
          <BarChart3 className="w-5 h-5 text-primary-400" />
          Risk Scoring System
        </h3>
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
            {[
              { level: 'Low', range: '0-25', color: 'bg-success-500', textColor: 'text-success-400', desc: 'URL appears safe' },
              { level: 'Medium', range: '26-50', color: 'bg-warning-500', textColor: 'text-warning-400', desc: 'Some concerns found' },
              { level: 'High', range: '51-75', color: 'bg-orange-500', textColor: 'text-orange-400', desc: 'Likely suspicious' },
              { level: 'Critical', range: '76-100', color: 'bg-danger-500', textColor: 'text-danger-400', desc: 'Highly likely phishing' },
            ].map((item, idx) => (
              <div key={idx} className="bg-dark-800/50 rounded-xl p-4 text-center">
                <div className={`w-4 h-4 rounded-full ${item.color} mx-auto mb-2`} />
                <p className={`text-lg font-bold ${item.textColor}`}>{item.level}</p>
                <p className="text-xs text-dark-500 mt-1">Score: {item.range}</p>
                <p className="text-xs text-dark-400 mt-1">{item.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </motion.div>

      {/* Tech Stack */}
      <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6 sm:p-8">
        <h3 className="text-lg font-bold text-white mb-6 flex items-center gap-2">
          <Cpu className="w-5 h-5 text-primary-400" />
          Technology Stack
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          {[
            { name: 'React 19', desc: 'Frontend Framework' },
            { name: 'TypeScript', desc: 'Type Safety' },
            { name: 'Tailwind CSS', desc: 'Styling' },
            { name: 'Recharts', desc: 'Data Visualization' },
            { name: 'Framer Motion', desc: 'Animations' },
            { name: 'Vite', desc: 'Build Tool' },
            { name: 'Lucide', desc: 'Icon Library' },
            { name: 'Python ML', desc: 'Backend Model' },
          ].map((tech, idx) => (
            <div key={idx} className="bg-dark-800/50 rounded-xl p-4 text-center hover:bg-dark-800/70 transition-colors">
              <p className="text-sm font-semibold text-white">{tech.name}</p>
              <p className="text-xs text-dark-500 mt-1">{tech.desc}</p>
            </div>
          ))}
        </div>
      </motion.div>

      {/* Tips */}
      <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6 sm:p-8 border-warning-500/20">
        <h3 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
          <AlertTriangle className="w-5 h-5 text-warning-400" />
          How to Stay Safe Online
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {[
            'Always check for HTTPS before entering sensitive information',
            'Be wary of URLs with IP addresses instead of domain names',
            'Look for misspellings in well-known brand names',
            'Don\'t click on shortened URLs from unknown sources',
            'Check for excessive subdomains (e.g., secure.login.bank.xyz)',
            'Be cautious of urgency-based language in URLs',
            'Verify URLs directly by typing them in your browser',
            'Use a phishing detection tool like PhishGuard AI',
          ].map((tip, idx) => (
            <div key={idx} className="flex items-start gap-2">
              <CheckCircle className="w-4 h-4 text-success-400 flex-shrink-0 mt-0.5" />
              <p className="text-sm text-dark-300">{tip}</p>
            </div>
          ))}
        </div>
      </motion.div>
    </motion.div>
  );
}
