import { useMemo, useState } from 'react';
import { ArrowUpRight, LogIn, Search, Trash2 } from 'lucide-react';
import {
  getRiskEmoji,
  type SavedScanRecord,
  type ScanClassification,
  type UserDisposition,
} from '../types/scan';

interface ScanHistoryViewProps {
  isSignedIn: boolean;
  authReady: boolean;
  scans: SavedScanRecord[];
  loading: boolean;
  loadError: string | null;
  onSignIn: () => Promise<void>;
  onUpdateDisposition: (
    scanId: string,
    disposition: UserDisposition,
    note: string,
  ) => Promise<void>;
  onDeleteScan: (scanId: string) => Promise<void>;
  onReopenInScanner: (scan: SavedScanRecord) => void;
  onGoToScanner: () => void;
}

const DISPOSITION_LABELS: Record<UserDisposition, string> = {
  unreviewed: 'Not reviewed yet',
  confirmed_threat: 'Confirmed scam',
  quarantined: 'Deleted / Blocked',
  false_positive: 'Actually safe',
};

export function ScanHistoryView({
  isSignedIn,
  authReady,
  scans,
  loading,
  loadError,
  onSignIn,
  onUpdateDisposition,
  onDeleteScan,
  onReopenInScanner,
  onGoToScanner,
}: ScanHistoryViewProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'all' | ScanClassification>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draftDisposition, setDraftDisposition] = useState<UserDisposition>('unreviewed');
  const [draftNote, setDraftNote] = useState('');
  const [isUpdating, setIsUpdating] = useState(false);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);

  const filteredScans = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return scans.filter((item) => {
      if (verdictFilter !== 'all' && item.classification !== verdictFilter) return false;
      if (!q) return true;
      return (
        item.sender.toLowerCase().includes(q) ||
        item.subject.toLowerCase().includes(q) ||
        item.body.toLowerCase().includes(q)
      );
    });
  }, [scans, searchTerm, verdictFilter]);

  const selectedScan = useMemo(
    () => scans.find((s) => s.id === selectedId) ?? filteredScans[0] ?? null,
    [scans, filteredScans, selectedId],
  );

  const handleSelectRow = (scan: SavedScanRecord) => {
    setSelectedId(scan.id);
    setDraftDisposition(scan.userDisposition);
    setDraftNote(scan.analystNote ?? '');
    setUpdateMsg(null);
  };

  const handleSaveTriage = async () => {
    if (!selectedScan) return;
    setIsUpdating(true);
    setUpdateMsg(null);
    try {
      await onUpdateDisposition(selectedScan.id, draftDisposition, draftNote);
      setUpdateMsg('Note saved.');
    } catch (err) {
      setUpdateMsg(err instanceof Error ? err.message : 'Failed to save note.');
    } finally {
      setIsUpdating(false);
    }
  };

  if (!authReady) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-8">
        <div className="h-6 w-48 bg-slate-100 rounded animate-pulse mb-4" />
        <div className="h-40 bg-slate-100 rounded animate-pulse" />
      </div>
    );
  }

  if (!isSignedIn) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-12 text-center max-w-xl mx-auto mt-8">
        <div className="w-12 h-12 rounded-xl bg-slate-100 flex items-center justify-center text-slate-700 mx-auto mb-4">
          <LogIn className="w-6 h-6" />
        </div>
        <h2 className="text-xl font-semibold text-slate-900">
          Sign in to View Saved Messages
        </h2>
        <p className="text-base text-slate-600 mt-2 leading-relaxed">
          Sign in with your Google account to keep a private record of checked emails and text messages.
        </p>
        <button
          type="button"
          onClick={onSignIn}
          className="mt-6 inline-flex items-center gap-2 px-6 py-3 text-base font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors cursor-pointer"
        >
          <LogIn className="w-4 h-4" />
          Sign in with Google
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {loadError && (
        <div className="p-4 bg-red-50 border border-red-200 rounded-xl text-sm text-red-800">
          {loadError}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search saved messages..."
                className="w-full pl-9 pr-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'phishing', label: '🚨 Scam' },
                  { id: 'suspicious', label: '⚠️ Caution' },
                  { id: 'legitimate', label: '✅ Safe' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setVerdictFilter(tab.id)}
                  className={`px-3 py-1.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    verdictFilter === tab.id
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3, 4].map((row) => (
                <div key={row} className="h-12 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : filteredScans.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-base font-medium text-slate-800">
                No saved messages yet
              </p>
              <p className="text-sm text-slate-500 mt-1">
                {scans.length === 0
                  ? 'Any checked message you save will appear here.'
                  : 'Try another search word or filter.'}
              </p>
              {scans.length === 0 && (
                <button
                  type="button"
                  onClick={onGoToScanner}
                  className="mt-4 px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors cursor-pointer"
                >
                  Go to Messages
                </button>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {filteredScans.map((scan) => {
                const isActive = selectedScan?.id === scan.id;
                const emoji = getRiskEmoji(scan.classification);
                return (
                  <button
                    key={scan.id}
                    type="button"
                    onClick={() => handleSelectRow(scan)}
                    className={`w-full text-left px-5 py-4 flex items-center gap-4 transition-colors cursor-pointer ${
                      isActive ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                    }`}
                  >
                    <span
                      role="img"
                      aria-label={emoji}
                      className="text-2xl leading-none shrink-0 select-none"
                    >
                      {emoji}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="text-base font-semibold text-slate-900 truncate">
                        {scan.subject || scan.body.slice(0, 60)}
                      </div>
                      <div className="text-sm text-slate-500 truncate mt-0.5">
                        {scan.sender || 'Unknown sender'}
                      </div>
                    </div>
                    <div className="text-xs font-mono tabular-nums text-slate-500 whitespace-nowrap shrink-0">
                      {new Date(scan.createdAtMs).toLocaleDateString()}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Selected Saved Message Details */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-6">
          {!selectedScan ? (
            <div className="py-12 text-center text-sm text-slate-500">
              Click any saved message on the left to read it.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-start gap-3.5 pb-4 border-b border-slate-100">
                <span
                  role="img"
                  aria-label={getRiskEmoji(selectedScan.classification)}
                  className="text-4xl leading-none shrink-0 select-none"
                >
                  {getRiskEmoji(selectedScan.classification)}
                </span>
                <div className="min-w-0">
                  <h3 className="text-lg font-semibold text-slate-900">
                    {selectedScan.subject || 'Saved Message'}
                  </h3>
                  <div className="text-sm text-slate-500 mt-0.5 break-all">
                    {selectedScan.sender || 'No sender'}
                  </div>
                </div>
              </div>

              <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-1.5">
                <p className="text-base font-medium text-slate-900 leading-relaxed">
                  {selectedScan.summary}
                </p>
                <p className="text-sm text-slate-700 leading-relaxed">
                  {selectedScan.recommendedAction}
                </p>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-500 mb-1.5">
                  Message Content
                </div>
                <div className="text-sm bg-white border border-slate-200 rounded-lg p-3.5 text-slate-700 max-h-44 overflow-y-auto whitespace-pre-wrap break-words">
                  {selectedScan.body}
                </div>
              </div>

              <div className="pt-3 border-t border-slate-100 space-y-3">
                <div>
                  <label
                    htmlFor="triage-disposition"
                    className="block text-sm font-medium text-slate-700 mb-1"
                  >
                    What did you decide?
                  </label>
                  <select
                    id="triage-disposition"
                    value={draftDisposition}
                    onChange={(e) => setDraftDisposition(e.target.value as UserDisposition)}
                    className="w-full px-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  >
                    {(Object.keys(DISPOSITION_LABELS) as UserDisposition[]).map((key) => (
                      <option key={key} value={key}>
                        {DISPOSITION_LABELS[key]}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="triage-note"
                    className="block text-sm font-medium text-slate-700 mb-1"
                  >
                    Personal Note
                  </label>
                  <textarea
                    id="triage-note"
                    rows={2}
                    maxLength={1000}
                    value={draftNote}
                    onChange={(e) => setDraftNote(e.target.value)}
                    placeholder="Add a reminder for yourself..."
                    className="w-full px-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  />
                </div>

                {updateMsg && <p className="text-sm text-slate-600">{updateMsg}</p>}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onReopenInScanner(selectedScan)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
                    >
                      <ArrowUpRight className="w-4 h-4" />
                      Re-open
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteScan(selectedScan.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-red-700 bg-red-50 hover:bg-red-100 rounded-lg transition-colors cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                      Delete
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={isUpdating}
                    onClick={handleSaveTriage}
                    className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                  >
                    {isUpdating ? 'Saving...' : 'Save Note'}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
