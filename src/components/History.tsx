import { motion, AnimatePresence } from 'framer-motion';
import {
  Clock, ShieldCheck, ShieldAlert, Trash2, Search,
  ChevronRight, Filter, SortAsc, SortDesc
} from 'lucide-react';
import { useState } from 'react';
import { ScanHistory } from '../types';

interface HistoryProps {
  history: ScanHistory[];
  onClear: () => void;
}

export default function History({ history, onClear }: HistoryProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState<'all' | 'phishing' | 'safe'>('all');
  const [sortOrder, setSortOrder] = useState<'newest' | 'oldest'>('newest');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filtered = history
    .filter(h => {
      const matchesSearch = h.url.toLowerCase().includes(searchTerm.toLowerCase());
      const matchesFilter =
        filterType === 'all' ||
        (filterType === 'phishing' && h.result.isPhishing) ||
        (filterType === 'safe' && !h.result.isPhishing);
      return matchesSearch && matchesFilter;
    })
    .sort((a, b) =>
      sortOrder === 'newest'
        ? new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
        : new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );

  const formatTime = (date: Date) => {
    const d = new Date(date);
    return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  };

  const formatDate = (date: Date) => {
    const d = new Date(date);
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  };

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="space-y-6"
    >
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Scan History</h2>
          <p className="text-dark-400 text-sm mt-1">{history.length} total scans recorded</p>
        </div>
        {history.length > 0 && (
          <button
            onClick={onClear}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-danger-500/10 border border-danger-500/30 text-danger-400 hover:bg-danger-500/20 transition-all text-sm"
          >
            <Trash2 className="w-4 h-4" />
            Clear All
          </button>
        )}
      </div>

      {/* Filters */}
      {history.length > 0 && (
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-500" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search URLs..."
              className="w-full bg-dark-800/50 border border-dark-700 rounded-lg pl-10 pr-4 py-2.5 text-sm text-white placeholder-dark-500 outline-none focus:border-primary-500/50 transition-colors"
            />
          </div>
          <div className="flex gap-2">
            <div className="flex items-center glass-card rounded-lg p-1">
              <Filter className="w-4 h-4 text-dark-500 ml-2 mr-1" />
              {(['all', 'phishing', 'safe'] as const).map(type => (
                <button
                  key={type}
                  onClick={() => setFilterType(type)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                    filterType === type
                      ? 'bg-primary-600/30 text-primary-300 border border-primary-500/30'
                      : 'text-dark-400 hover:text-dark-200'
                  }`}
                >
                  {type.charAt(0).toUpperCase() + type.slice(1)}
                </button>
              ))}
            </div>
            <button
              onClick={() => setSortOrder(sortOrder === 'newest' ? 'oldest' : 'newest')}
              className="flex items-center gap-1 px-3 py-1.5 glass-card rounded-lg text-xs text-dark-400 hover:text-dark-200 transition-colors"
            >
              {sortOrder === 'newest' ? <SortDesc className="w-4 h-4" /> : <SortAsc className="w-4 h-4" />}
              {sortOrder === 'newest' ? 'Newest' : 'Oldest'}
            </button>
          </div>
        </div>
      )}

      {/* History List */}
      {filtered.length === 0 ? (
        <div className="glass-card rounded-2xl p-12 text-center">
          <Clock className="w-16 h-16 text-dark-600 mx-auto mb-4" />
          <h3 className="text-xl font-bold text-dark-300">
            {history.length === 0 ? 'No History Yet' : 'No Results Found'}
          </h3>
          <p className="text-dark-500 mt-2">
            {history.length === 0
              ? 'Your scan history will appear here after you analyze URLs.'
              : 'Try adjusting your search or filter criteria.'}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <AnimatePresence>
            {filtered.map((item, idx) => (
              <motion.div
                key={item.id}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                transition={{ delay: idx * 0.03 }}
                className="glass-card rounded-xl overflow-hidden hover:border-primary-500/20 transition-all"
              >
                <button
                  onClick={() => setExpandedId(expandedId === item.id ? null : item.id)}
                  className="w-full p-4 flex items-center gap-4 text-left"
                >
                  <div className={`w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0 ${
                    item.result.isPhishing
                      ? 'bg-danger-500/10 border border-danger-500/30'
                      : 'bg-success-500/10 border border-success-500/30'
                  }`}>
                    {item.result.isPhishing ? (
                      <ShieldAlert className="w-5 h-5 text-danger-400" />
                    ) : (
                      <ShieldCheck className="w-5 h-5 text-success-400" />
                    )}
                  </div>

                  <div className="flex-1 min-w-0">
                    <p className="text-sm text-white truncate">{item.url}</p>
                    <div className="flex items-center gap-3 mt-1">
                      <span className={`text-xs font-medium ${
                        item.result.isPhishing ? 'text-danger-400' : 'text-success-400'
                      }`}>
                        {item.result.isPhishing ? 'Phishing' : 'Safe'}
                      </span>
                      <span className="text-xs text-dark-500">•</span>
                      <span className="text-xs text-dark-500">Risk: {item.result.riskScore}%</span>
                      <span className="text-xs text-dark-500">•</span>
                      <span className="text-xs text-dark-500">{formatDate(item.timestamp)} {formatTime(item.timestamp)}</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 flex-shrink-0">
                    <span className={`px-2 py-1 rounded-md text-xs font-medium ${
                      item.result.riskLevel === 'Low' ? 'bg-success-500/10 text-success-400' :
                      item.result.riskLevel === 'Medium' ? 'bg-warning-500/10 text-warning-400' :
                      item.result.riskLevel === 'High' ? 'bg-orange-500/10 text-orange-400' :
                      'bg-danger-500/10 text-danger-400'
                    }`}>
                      {item.result.riskLevel}
                    </span>
                    <ChevronRight className={`w-4 h-4 text-dark-500 transition-transform ${
                      expandedId === item.id ? 'rotate-90' : ''
                    }`} />
                  </div>
                </button>

                <AnimatePresence>
                  {expandedId === item.id && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      className="overflow-hidden"
                    >
                      <div className="px-4 pb-4 space-y-3 border-t border-dark-700/50 pt-3">
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                          <div className="bg-dark-800/50 rounded-lg p-3 text-center">
                            <p className="text-xs text-dark-500">Confidence</p>
                            <p className="text-sm font-bold text-white">{item.result.confidence}%</p>
                          </div>
                          <div className="bg-dark-800/50 rounded-lg p-3 text-center">
                            <p className="text-xs text-dark-500">URL Length</p>
                            <p className="text-sm font-bold text-white">{item.result.features.urlLength}</p>
                          </div>
                          <div className="bg-dark-800/50 rounded-lg p-3 text-center">
                            <p className="text-xs text-dark-500">HTTPS</p>
                            <p className={`text-sm font-bold ${item.result.features.hasHTTPS ? 'text-success-400' : 'text-danger-400'}`}>
                              {item.result.features.hasHTTPS ? 'Yes' : 'No'}
                            </p>
                          </div>
                          <div className="bg-dark-800/50 rounded-lg p-3 text-center">
                            <p className="text-xs text-dark-500">Keywords</p>
                            <p className="text-sm font-bold text-white">{item.result.features.suspiciousWordCount}</p>
                          </div>
                        </div>
                        <div className="space-y-1">
                          {item.result.details.map((d, i) => (
                            <p key={i} className="text-xs text-dark-400">{d}</p>
                          ))}
                        </div>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </motion.div>
            ))}
          </AnimatePresence>
        </div>
      )}
    </motion.div>
  );
}
