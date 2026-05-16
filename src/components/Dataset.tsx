import { motion } from 'framer-motion';
import {
  Database, Download, ShieldCheck, ShieldAlert,
  BarChart3, FileText, Table
} from 'lucide-react';
import {
  ScatterChart, Scatter, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, Cell,
  BarChart, Bar, Legend
} from 'recharts';
import { sampleDataset, analyzeURL } from '../engine/phishingDetector';
import { useMemo } from 'react';

export default function Dataset() {
  const analyzedDataset = useMemo(() =>
    sampleDataset.map(item => {
      const result = analyzeURL(item.url);
      return {
        ...item,
        riskScore: result.riskScore,
        confidence: result.confidence,
        urlLength: result.features.urlLength,
        entropy: result.features.entropy,
        hasHTTPS: result.features.hasHTTPS,
        numDots: result.features.numDots,
        numSubdomains: result.features.numSubdomains,
        suspiciousWords: result.features.suspiciousWordCount,
      };
    }),
    []
  );

  const scatterData = analyzedDataset.map(item => ({
    x: item.urlLength,
    y: item.riskScore,
    label: item.label,
    url: item.url,
  }));

  const featureComparison = [
    {
      feature: 'Avg URL Length',
      Safe: Math.round(analyzedDataset.filter(d => d.label === 'Safe').reduce((s, d) => s + d.urlLength, 0) / analyzedDataset.filter(d => d.label === 'Safe').length),
      Phishing: Math.round(analyzedDataset.filter(d => d.label === 'Phishing').reduce((s, d) => s + d.urlLength, 0) / analyzedDataset.filter(d => d.label === 'Phishing').length),
    },
    {
      feature: 'Avg Dots',
      Safe: +(analyzedDataset.filter(d => d.label === 'Safe').reduce((s, d) => s + d.numDots, 0) / analyzedDataset.filter(d => d.label === 'Safe').length).toFixed(1),
      Phishing: +(analyzedDataset.filter(d => d.label === 'Phishing').reduce((s, d) => s + d.numDots, 0) / analyzedDataset.filter(d => d.label === 'Phishing').length).toFixed(1),
    },
    {
      feature: 'Avg Entropy',
      Safe: +(analyzedDataset.filter(d => d.label === 'Safe').reduce((s, d) => s + d.entropy, 0) / analyzedDataset.filter(d => d.label === 'Safe').length).toFixed(2),
      Phishing: +(analyzedDataset.filter(d => d.label === 'Phishing').reduce((s, d) => s + d.entropy, 0) / analyzedDataset.filter(d => d.label === 'Phishing').length).toFixed(2),
    },
    {
      feature: 'Avg Keywords',
      Safe: +(analyzedDataset.filter(d => d.label === 'Safe').reduce((s, d) => s + d.suspiciousWords, 0) / analyzedDataset.filter(d => d.label === 'Safe').length).toFixed(1),
      Phishing: +(analyzedDataset.filter(d => d.label === 'Phishing').reduce((s, d) => s + d.suspiciousWords, 0) / analyzedDataset.filter(d => d.label === 'Phishing').length).toFixed(1),
    },
    {
      feature: 'Avg Subdomains',
      Safe: +(analyzedDataset.filter(d => d.label === 'Safe').reduce((s, d) => s + d.numSubdomains, 0) / analyzedDataset.filter(d => d.label === 'Safe').length).toFixed(1),
      Phishing: +(analyzedDataset.filter(d => d.label === 'Phishing').reduce((s, d) => s + d.numSubdomains, 0) / analyzedDataset.filter(d => d.label === 'Phishing').length).toFixed(1),
    },
  ];

  const downloadCSV = () => {
    const headers = ['URL', 'Label', 'Risk Score', 'URL Length', 'Entropy', 'HTTPS', 'Dots', 'Subdomains', 'Suspicious Words'];
    const rows = analyzedDataset.map(d => [
      d.url, d.label, d.riskScore, d.urlLength, d.entropy,
      d.hasHTTPS ? 'Yes' : 'No', d.numDots, d.numSubdomains, d.suspiciousWords
    ]);
    const csvContent = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'phishing_dataset.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const containerVariants = {
    hidden: { opacity: 0 },
    show: { opacity: 1, transition: { staggerChildren: 0.1 } },
  };

  const itemVariants = {
    hidden: { opacity: 0, y: 20 },
    show: { opacity: 1, y: 0 },
  };

  return (
    <motion.div
      variants={containerVariants}
      initial="hidden"
      animate="show"
      className="space-y-6"
    >
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Training Dataset</h2>
          <p className="text-dark-400 text-sm mt-1">
            Sample dataset used for model training & visualization ({analyzedDataset.length} samples)
          </p>
        </div>
        <button
          onClick={downloadCSV}
          className="flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-primary-600 to-primary-500 text-white text-sm font-medium hover:from-primary-500 hover:to-primary-400 transition-all"
        >
          <Download className="w-4 h-4" />
          Download CSV
        </button>
      </div>

      {/* Dataset Stats */}
      <motion.div variants={itemVariants} className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="glass-card rounded-xl p-4 flex items-center gap-3">
          <Database className="w-8 h-8 text-primary-400" />
          <div>
            <p className="text-xs text-dark-500">Total Samples</p>
            <p className="text-xl font-bold text-white">{analyzedDataset.length}</p>
          </div>
        </div>
        <div className="glass-card rounded-xl p-4 flex items-center gap-3">
          <ShieldCheck className="w-8 h-8 text-success-400" />
          <div>
            <p className="text-xs text-dark-500">Safe URLs</p>
            <p className="text-xl font-bold text-success-400">{analyzedDataset.filter(d => d.label === 'Safe').length}</p>
          </div>
        </div>
        <div className="glass-card rounded-xl p-4 flex items-center gap-3">
          <ShieldAlert className="w-8 h-8 text-danger-400" />
          <div>
            <p className="text-xs text-dark-500">Phishing URLs</p>
            <p className="text-xl font-bold text-danger-400">{analyzedDataset.filter(d => d.label === 'Phishing').length}</p>
          </div>
        </div>
        <div className="glass-card rounded-xl p-4 flex items-center gap-3">
          <FileText className="w-8 h-8 text-cyan-400" />
          <div>
            <p className="text-xs text-dark-500">Features</p>
            <p className="text-xl font-bold text-white">13</p>
          </div>
        </div>
      </motion.div>

      {/* Visualizations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Scatter Plot */}
        <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
          <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4 flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-primary-400" />
            URL Length vs Risk Score
          </h3>
          <ResponsiveContainer width="100%" height={300}>
            <ScatterChart>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis type="number" dataKey="x" name="URL Length" stroke="#64748b" fontSize={12} />
              <YAxis type="number" dataKey="y" name="Risk Score" stroke="#64748b" fontSize={12} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#1e293b',
                  border: '1px solid #334155',
                  borderRadius: '12px',
                  color: '#e2e8f0',
                }}
                formatter={(value: any, name: any) => [value, name === 'x' ? 'URL Length' : 'Risk Score']}
              />
              <Scatter data={scatterData} name="URLs">
                {scatterData.map((entry, index) => (
                  <Cell
                    key={`cell-${index}`}
                    fill={entry.label === 'Safe' ? '#22c55e' : '#ef4444'}
                  />
                ))}
              </Scatter>
            </ScatterChart>
          </ResponsiveContainer>
          <div className="flex justify-center gap-4 mt-2 text-xs text-dark-400">
            <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-success-500" /> Safe</span>
            <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-danger-500" /> Phishing</span>
          </div>
        </motion.div>

        {/* Feature Comparison */}
        <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
          <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4 flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-primary-400" />
            Feature Comparison: Safe vs Phishing
          </h3>
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={featureComparison}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="feature" stroke="#64748b" fontSize={10} />
              <YAxis stroke="#64748b" fontSize={12} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#1e293b',
                  border: '1px solid #334155',
                  borderRadius: '12px',
                  color: '#e2e8f0',
                }}
              />
              <Legend wrapperStyle={{ color: '#94a3b8', fontSize: '12px' }} />
              <Bar dataKey="Safe" fill="#22c55e" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Phishing" fill="#ef4444" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </motion.div>
      </div>

      {/* Dataset Table */}
      <motion.div variants={itemVariants} className="glass-card rounded-2xl overflow-hidden">
        <div className="p-4 border-b border-dark-700/50 flex items-center gap-2">
          <Table className="w-4 h-4 text-primary-400" />
          <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider">Dataset Preview</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="bg-dark-800/50">
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">#</th>
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">URL</th>
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">Label</th>
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">Risk</th>
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">Length</th>
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">HTTPS</th>
                <th className="text-left px-4 py-3 text-xs text-dark-500 font-medium uppercase tracking-wider">Entropy</th>
              </tr>
            </thead>
            <tbody>
              {analyzedDataset.map((item, idx) => (
                <tr key={idx} className="border-t border-dark-800/50 hover:bg-dark-800/30 transition-colors">
                  <td className="px-4 py-3 text-dark-500">{idx + 1}</td>
                  <td className="px-4 py-3 text-dark-300 max-w-xs truncate">{item.url}</td>
                  <td className="px-4 py-3">
                    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium ${
                      item.label === 'Safe'
                        ? 'bg-success-500/10 text-success-400'
                        : 'bg-danger-500/10 text-danger-400'
                    }`}>
                      {item.label === 'Safe' ? <ShieldCheck className="w-3 h-3" /> : <ShieldAlert className="w-3 h-3" />}
                      {item.label}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div className="w-12 h-1.5 bg-dark-700 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            item.riskScore <= 25 ? 'bg-success-400' :
                            item.riskScore <= 50 ? 'bg-warning-400' :
                            item.riskScore <= 75 ? 'bg-orange-400' :
                            'bg-danger-400'
                          }`}
                          style={{ width: `${item.riskScore}%` }}
                        />
                      </div>
                      <span className="text-dark-400 text-xs">{item.riskScore}</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-dark-400">{item.urlLength}</td>
                  <td className="px-4 py-3">
                    {item.hasHTTPS ? (
                      <span className="text-success-400 text-xs">✓ Yes</span>
                    ) : (
                      <span className="text-danger-400 text-xs">✗ No</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-dark-400">{item.entropy}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </motion.div>
    </motion.div>
  );
}
