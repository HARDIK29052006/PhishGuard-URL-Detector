import { motion } from 'framer-motion';
import {
  Shield, ShieldCheck, ShieldAlert, TrendingUp,
  BarChart3, Activity, Target, Gauge
} from 'lucide-react';
import {
  PieChart, Pie, Cell, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  AreaChart, Area, RadarChart, PolarGrid, PolarAngleAxis,
  PolarRadiusAxis, Radar, Legend
} from 'recharts';
import { ScanHistory } from '../types';

interface DashboardProps {
  history: ScanHistory[];
}

export default function Dashboard({ history }: DashboardProps) {
  const totalScans = history.length;
  const phishingCount = history.filter(h => h.result.isPhishing).length;
  const safeCount = totalScans - phishingCount;
  const avgConfidence = totalScans > 0
    ? Math.round(history.reduce((sum, h) => sum + h.result.confidence, 0) / totalScans * 10) / 10
    : 0;
  const avgRisk = totalScans > 0
    ? Math.round(history.reduce((sum, h) => sum + h.result.riskScore, 0) / totalScans)
    : 0;

  const pieData = [
    { name: 'Safe', value: safeCount || 0, color: '#22c55e' },
    { name: 'Phishing', value: phishingCount || 0, color: '#ef4444' },
  ];

  const riskDistribution = [
    { range: '0-20', count: history.filter(h => h.result.riskScore <= 20).length, fill: '#22c55e' },
    { range: '21-40', count: history.filter(h => h.result.riskScore > 20 && h.result.riskScore <= 40).length, fill: '#4ade80' },
    { range: '41-60', count: history.filter(h => h.result.riskScore > 40 && h.result.riskScore <= 60).length, fill: '#fbbf24' },
    { range: '61-80', count: history.filter(h => h.result.riskScore > 60 && h.result.riskScore <= 80).length, fill: '#f97316' },
    { range: '81-100', count: history.filter(h => h.result.riskScore > 80).length, fill: '#ef4444' },
  ];

  // Time series data
  const timeSeriesData = history.slice(-20).map((h, idx) => ({
    scan: idx + 1,
    risk: h.result.riskScore,
    confidence: h.result.confidence,
  }));

  // Radar data for feature analysis
  const featureAvgs = totalScans > 0 ? {
    'URL Length': Math.round(history.reduce((s, h) => s + Math.min(h.result.features.urlLength / 150 * 100, 100), 0) / totalScans),
    'Dots': Math.round(history.reduce((s, h) => s + Math.min(h.result.features.numDots / 8 * 100, 100), 0) / totalScans),
    'Special Chars': Math.round(history.reduce((s, h) => s + Math.min(h.result.features.numSpecialChars / 10 * 100, 100), 0) / totalScans),
    'Entropy': Math.round(history.reduce((s, h) => s + Math.min(h.result.features.entropy / 5 * 100, 100), 0) / totalScans),
    'Subdomains': Math.round(history.reduce((s, h) => s + Math.min(h.result.features.numSubdomains / 5 * 100, 100), 0) / totalScans),
    'Keywords': Math.round(history.reduce((s, h) => s + Math.min(h.result.features.suspiciousWordCount / 5 * 100, 100), 0) / totalScans),
  } : {
    'URL Length': 30,
    'Dots': 20,
    'Special Chars': 15,
    'Entropy': 40,
    'Subdomains': 25,
    'Keywords': 35,
  };

  const radarData = Object.entries(featureAvgs).map(([key, value]) => ({
    feature: key,
    value,
  }));

  const stats = [
    {
      label: 'Total Scans',
      value: totalScans,
      icon: BarChart3,
      color: 'from-primary-500 to-primary-600',
      textColor: 'text-primary-400',
    },
    {
      label: 'Phishing Detected',
      value: phishingCount,
      icon: ShieldAlert,
      color: 'from-danger-500 to-danger-600',
      textColor: 'text-danger-400',
    },
    {
      label: 'Safe URLs',
      value: safeCount,
      icon: ShieldCheck,
      color: 'from-success-500 to-success-600',
      textColor: 'text-success-400',
    },
    {
      label: 'Avg Confidence',
      value: `${avgConfidence}%`,
      icon: Target,
      color: 'from-cyan-500 to-cyan-600',
      textColor: 'text-cyan-400',
    },
  ];

  const containerVariants = {
    hidden: { opacity: 0 },
    show: {
      opacity: 1,
      transition: { staggerChildren: 0.1 },
    },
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
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white">Analytics Dashboard</h2>
          <p className="text-dark-400 text-sm mt-1">Real-time overview of your scanning activity</p>
        </div>
        <div className="flex items-center gap-2 text-xs text-dark-500">
          <Activity className="w-4 h-4 text-success-400" />
          <span>Live Data</span>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {stats.map((stat, idx) => (
          <motion.div
            key={idx}
            variants={itemVariants}
            className="glass-card rounded-xl p-5 hover:border-primary-500/30 transition-all duration-300"
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-xs text-dark-500 uppercase tracking-wider">{stat.label}</p>
                <p className={`text-2xl font-bold mt-2 ${stat.textColor}`}>{stat.value}</p>
              </div>
              <div className={`w-10 h-10 rounded-xl bg-gradient-to-br ${stat.color} flex items-center justify-center opacity-80`}>
                <stat.icon className="w-5 h-5 text-white" />
              </div>
            </div>
          </motion.div>
        ))}
      </div>

      {totalScans === 0 ? (
        <motion.div variants={itemVariants} className="glass-card rounded-2xl p-12 text-center">
          <Shield className="w-16 h-16 text-dark-600 mx-auto mb-4" />
          <h3 className="text-xl font-bold text-dark-300">No Scans Yet</h3>
          <p className="text-dark-500 mt-2 max-w-md mx-auto">
            Start scanning URLs to see analytics and visualizations. Your scan history and statistics will appear here.
          </p>
        </motion.div>
      ) : (
        <>
          {/* Charts Row 1 */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Pie Chart */}
            <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
              <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                <Gauge className="w-4 h-4 text-primary-400" />
                Detection Distribution
              </h3>
              <ResponsiveContainer width="100%" height={280}>
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={70}
                    outerRadius={100}
                    paddingAngle={5}
                    dataKey="value"
                    stroke="none"
                  >
                    {pieData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '12px',
                      color: '#e2e8f0',
                    }}
                  />
                  <Legend
                    wrapperStyle={{ color: '#94a3b8', fontSize: '12px' }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex justify-center gap-6 mt-2">
                <div className="text-center">
                  <p className="text-2xl font-bold text-success-400">{safeCount}</p>
                  <p className="text-xs text-dark-500">Safe</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-danger-400">{phishingCount}</p>
                  <p className="text-xs text-dark-500">Phishing</p>
                </div>
              </div>
            </motion.div>

            {/* Risk Distribution Bar Chart */}
            <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
              <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-primary-400" />
                Risk Score Distribution
              </h3>
              <ResponsiveContainer width="100%" height={320}>
                <BarChart data={riskDistribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="range" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '12px',
                      color: '#e2e8f0',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {riskDistribution.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </motion.div>
          </div>

          {/* Charts Row 2 */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Time Series */}
            <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
              <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-primary-400" />
                Risk Score Trend
              </h3>
              <ResponsiveContainer width="100%" height={280}>
                <AreaChart data={timeSeriesData}>
                  <defs>
                    <linearGradient id="colorRisk" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="colorConf" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#6366f1" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#6366f1" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="scan" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '12px',
                      color: '#e2e8f0',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="risk"
                    stroke="#ef4444"
                    fillOpacity={1}
                    fill="url(#colorRisk)"
                    name="Risk Score"
                  />
                  <Area
                    type="monotone"
                    dataKey="confidence"
                    stroke="#6366f1"
                    fillOpacity={1}
                    fill="url(#colorConf)"
                    name="Confidence"
                  />
                  <Legend wrapperStyle={{ color: '#94a3b8', fontSize: '12px' }} />
                </AreaChart>
              </ResponsiveContainer>
            </motion.div>

            {/* Radar Chart */}
            <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
              <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                <Target className="w-4 h-4 text-primary-400" />
                Average Feature Profile
              </h3>
              <ResponsiveContainer width="100%" height={280}>
                <RadarChart cx="50%" cy="50%" outerRadius="70%" data={radarData}>
                  <PolarGrid stroke="#334155" />
                  <PolarAngleAxis dataKey="feature" stroke="#64748b" fontSize={10} />
                  <PolarRadiusAxis stroke="#334155" fontSize={10} />
                  <Radar
                    name="Avg Score"
                    dataKey="value"
                    stroke="#6366f1"
                    fill="#6366f1"
                    fillOpacity={0.3}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '12px',
                      color: '#e2e8f0',
                    }}
                  />
                </RadarChart>
              </ResponsiveContainer>
            </motion.div>
          </div>

          {/* Additional Stats */}
          <motion.div variants={itemVariants} className="glass-card rounded-2xl p-6">
            <h3 className="text-sm font-medium text-dark-300 uppercase tracking-wider mb-4">Quick Insights</h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="bg-dark-800/50 rounded-xl p-4 text-center">
                <p className="text-xs text-dark-500">Detection Rate</p>
                <p className="text-xl font-bold text-primary-400 mt-1">
                  {totalScans > 0 ? Math.round(phishingCount / totalScans * 100) : 0}%
                </p>
              </div>
              <div className="bg-dark-800/50 rounded-xl p-4 text-center">
                <p className="text-xs text-dark-500">Avg Risk Score</p>
                <p className="text-xl font-bold text-warning-400 mt-1">{avgRisk}</p>
              </div>
              <div className="bg-dark-800/50 rounded-xl p-4 text-center">
                <p className="text-xs text-dark-500">Highest Risk</p>
                <p className="text-xl font-bold text-danger-400 mt-1">
                  {totalScans > 0 ? Math.max(...history.map(h => h.result.riskScore)) : 0}
                </p>
              </div>
              <div className="bg-dark-800/50 rounded-xl p-4 text-center">
                <p className="text-xs text-dark-500">Lowest Risk</p>
                <p className="text-xl font-bold text-success-400 mt-1">
                  {totalScans > 0 ? Math.min(...history.map(h => h.result.riskScore)) : 0}
                </p>
              </div>
            </div>
          </motion.div>
        </>
      )}
    </motion.div>
  );
}
