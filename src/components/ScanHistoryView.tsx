import { useMemo, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  LogIn,
  Search,
  Trash2,
} from 'lucide-react';
import type { SavedScanRecord, ScanClassification, UserDisposition } from '../types/scan';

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
  unreviewed: 'Unreviewed',
  confirmed_threat: 'Confirmed Threat',
  quarantined: 'Quarantined',
  false_positive: 'False Positive',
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
        item.body.toLowerCase().includes(q) ||
        item.datasetMatch.toLowerCase().includes(q)
      );
    });
  }, [scans, searchTerm, verdictFilter]);

  const selectedScan = useMemo(
    () => scans.find((s) => s.id === selectedId) ?? filteredScans[0] ?? null,
    [scans, filteredScans, selectedId],
  );

  const stats = useMemo(() => {
    let phishing = 0;
    let suspicious = 0;
    let legitimate = 0;
    for (const s of scans) {
      if (s.classification === 'phishing') phishing += 1;
      else if (s.classification === 'suspicious') suspicious += 1;
      else legitimate += 1;
    }
    return { total: scans.length, phishing, suspicious, legitimate };
  }, [scans]);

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
      setUpdateMsg('Triage notes saved.');
    } catch (err) {
      setUpdateMsg(err instanceof Error ? err.message : 'Failed to update record.');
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
        <h2 className="text-lg font-semibold text-slate-900">
          Sign in to View Your Scan History
        </h2>
        <p className="text-sm text-slate-500 mt-2 leading-relaxed">
          Connect your Google account to save analyzed emails and messages, track triage dispositions, and access your private scan archive across sessions.
        </p>
        <button
          type="button"
          onClick={onSignIn}
          className="mt-6 inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors cursor-pointer"
        >
          <LogIn className="w-4 h-4" />
          Sign in with Google
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs text-slate-500">Saved Scans</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {stats.total}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500">Phishing Flagged</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-600 mt-1">
            {stats.phishing}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500">Suspicious</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-600 mt-1">
            {stats.suspicious}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500">Legitimate</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 mt-1">
            {stats.legitimate}
          </div>
        </div>
      </section>

      {loadError && (
        <div className="p-4 bg-red-50 border border-red-200 rounded-xl text-xs text-red-800">
          {loadError}
        </div>
      )}

      {/* Main Grid + Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search sender, subject, or body..."
                className="w-full pl-9 pr-3 py-1.5 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
              {(['all', 'phishing', 'suspicious', 'legitimate'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setVerdictFilter(tab)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md capitalize transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    verdictFilter === tab
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3, 4].map((row) => (
                <div key={row} className="h-10 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : filteredScans.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-800">
                No matching scan records
              </p>
              <p className="text-xs text-slate-500 mt-1">
                {scans.length === 0
                  ? 'Analyze a message in the Threat Scanner and save it to build your audit log.'
                  : 'Try adjusting your search query or verdict filter.'}
              </p>
              {scans.length === 0 && (
                <button
                  type="button"
                  onClick={onGoToScanner}
                  className="mt-4 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors cursor-pointer"
                >
                  Open Threat Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] font-semibold text-slate-500 bg-slate-50">
                    <th className="py-2.5 px-4">Verdict</th>
                    <th className="py-2.5 px-4">Message</th>
                    <th className="py-2.5 px-4 text-right">Risk</th>
                    <th className="py-2.5 px-4 text-right">Date</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {filteredScans.map((scan) => {
                    const isActive = selectedScan?.id === scan.id;
                    return (
                      <tr
                        key={scan.id}
                        onClick={() => handleSelectRow(scan)}
                        className={`cursor-pointer transition-colors ${
                          isActive ? 'bg-blue-50/60' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="py-3 px-4 whitespace-nowrap">
                          <span className="inline-flex items-center gap-1.5 font-medium">
                            {scan.classification === 'phishing' ? (
                              <>
                                <AlertOctagon className="w-3.5 h-3.5 text-red-600" />
                                <span className="text-red-700">Phishing</span>
                              </>
                            ) : scan.classification === 'suspicious' ? (
                              <>
                                <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                                <span className="text-amber-700">Suspicious</span>
                              </>
                            ) : (
                              <>
                                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                                <span className="text-emerald-700">Legitimate</span>
                              </>
                            )}
                          </span>
                        </td>
                        <td className="py-3 px-4 max-w-[260px]">
                          <div className="font-medium text-slate-900 truncate">
                            {scan.subject || scan.body.slice(0, 60)}
                          </div>
                          <div className="text-[11px] text-slate-500 truncate mt-0.5">
                            {scan.sender || 'Unknown sender'} · {scan.channel.toUpperCase()}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold text-slate-900">
                          {scan.riskScore}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {new Date(scan.createdAtMs).toLocaleDateString()}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Column: Selected Scan Inspector */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-6">
          {!selectedScan ? (
            <div className="py-12 text-center text-xs text-slate-500">
              Select any scan from the list to inspect its forensic signals and update triage status.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-100">
                <div className="min-w-0">
                  <h3 className="text-base font-semibold text-slate-900 truncate">
                    {selectedScan.subject || 'Message Inspection'}
                  </h3>
                  <div className="text-xs text-slate-500 mt-1 truncate">
                    {selectedScan.sender || 'No sender'} · {selectedScan.datasetMatch}
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-xs text-slate-500">Risk Score</div>
                  <div className="text-xl font-semibold font-mono tabular-nums text-slate-900">
                    {selectedScan.riskScore}/100
                  </div>
                </div>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-700 mb-1">
                  Summary
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">
                  {selectedScan.summary}
                </p>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-700 mb-1">
                  Message Excerpt
                </div>
                <pre className="text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg p-3 text-slate-700 max-h-40 overflow-y-auto whitespace-pre-wrap break-words">
                  {selectedScan.body}
                </pre>
              </div>

              <div className="pt-3 border-t border-slate-100 space-y-3">
                <div>
                  <label
                    htmlFor="triage-disposition"
                    className="block text-xs font-semibold text-slate-700 mb-1"
                  >
                    Analyst Disposition
                  </label>
                  <select
                    id="triage-disposition"
                    value={draftDisposition}
                    onChange={(e) => setDraftDisposition(e.target.value as UserDisposition)}
                    className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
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
                    className="block text-xs font-semibold text-slate-700 mb-1"
                  >
                    Triage Note
                  </label>
                  <textarea
                    id="triage-note"
                    rows={2}
                    maxLength={1000}
                    value={draftNote}
                    onChange={(e) => setDraftNote(e.target.value)}
                    placeholder="Optional analyst verification notes..."
                    className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  />
                </div>

                {updateMsg && (
                  <p className="text-xs text-slate-600">{updateMsg}</p>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onReopenInScanner(selectedScan)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
                    >
                      <ArrowUpRight className="w-3.5 h-3.5" />
                      Re-open
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteScan(selectedScan.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 bg-red-50 hover:bg-red-100 rounded-lg transition-colors cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Delete
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={isUpdating}
                    onClick={handleSaveTriage}
                    className="px-4 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                  >
                    {isUpdating ? 'Saving...' : 'Save Disposition'}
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
