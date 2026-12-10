import { useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Database,
  History,
  LogIn,
  LogOut,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { DatasetExplorerView } from './components/DatasetExplorerView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ScanHistoryView } from './components/ScanHistoryView';
import { ScannerWorkspace } from './components/ScannerWorkspace';
import type { BenchmarkSample } from './data/phishingDataset';
import {
  auth,
  deleteScanRecord,
  saveScanToFirestore,
  signInWithGoogle,
  signOutUser,
  subscribeToUserScans,
  syncUserRecords,
  updateScanDisposition,
} from './lib/firebase';
import type {
  AnalyzeApiResponse,
  SavedScanRecord,
  ScanChannel,
  UserDisposition,
} from './types/scan';

type WorkspaceTab = 'scanner' | 'history' | 'dataset';

function AppShell() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('scanner');

  // Firebase Auth state
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  // Scanner state
  const [channel, setChannel] = useState<ScanChannel>('email');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [urls, setUrls] = useState('');
  const [body, setBody] = useState('');
  const [analysis, setAnalysis] = useState<AnalyzeApiResponse | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);

  // Save & History state
  const [isSaving, setIsSaving] = useState(false);
  const [savedScanId, setSavedScanId] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [scans, setScans] = useState<SavedScanRecord[]>([]);
  const [scansLoading, setScansLoading] = useState(false);
  const [scansError, setScansError] = useState<string | null>(null);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (nextUser) => {
      setUser(nextUser);
      setAuthReady(true);
      if (nextUser) {
        syncUserRecords(nextUser).catch((err) => {
          console.error('Failed to sync user profile:', err);
        });
      }
    });
    return unsubscribe;
  }, []);

  useEffect(() => {
    const uid = user?.uid;
    if (!authReady || !uid) {
      setScans([]);
      setScansLoading(false);
      return;
    }

    setScansLoading(true);
    setScansError(null);
    const unsubscribe = subscribeToUserScans(
      uid,
      (items) => {
        setScans(items);
        setScansLoading(false);
      },
      (err) => {
        setScansError(err.message);
        setScansLoading(false);
      },
    );
    return unsubscribe;
  }, [authReady, user?.uid]);

  const handleSignIn = async () => {
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Google Sign-In failed.');
    }
  };

  const handleSignOut = async () => {
    setAuthError(null);
    await signOutUser();
  };

  const handleAnalyze = async () => {
    setIsAnalyzing(true);
    setAnalyzeError(null);
    setSavedScanId(null);
    setSaveError(null);
    try {
      const response = await fetch('/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email_text: body,
          sender,
          subject,
          urls,
          channel,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || `Server responded with status ${response.status}`);
      }
      setAnalysis(data as AnalyzeApiResponse);
    } catch (err) {
      setAnalyzeError(
        err instanceof Error ? err.message : 'Failed to reach analysis service.',
      );
      setAnalysis(null);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleResetScanner = () => {
    setSender('');
    setSubject('');
    setUrls('');
    setBody('');
    setAnalysis(null);
    setAnalyzeError(null);
    setSavedScanId(null);
    setSaveError(null);
  };

  const handleSaveScan = async () => {
    if (!user || !analysis) return;
    setIsSaving(true);
    setSaveError(null);
    try {
      const id = await saveScanToFirestore({
        uid: user.uid,
        channel,
        sender,
        subject,
        body,
        urls,
        analysis,
      });
      setSavedScanId(id);
    } catch (err) {
      setSaveError(
        err instanceof Error ? err.message : 'Could not save scan to Firestore.',
      );
    } finally {
      setIsSaving(false);
    }
  };

  const handleLoadSample = (sample: BenchmarkSample) => {
    setChannel(sample.channel);
    setSender(sample.sender);
    setSubject(sample.subject);
    setUrls(sample.urls);
    setBody(sample.body);
    setAnalysis(null);
    setAnalyzeError(null);
    setSavedScanId(null);
    setSaveError(null);
    setActiveTab('scanner');
  };

  const handleReopenInScanner = (scan: SavedScanRecord) => {
    setChannel(scan.channel);
    setSender(scan.sender);
    setSubject(scan.subject);
    setUrls(scan.urls);
    setBody(scan.body);
    setAnalysis(null);
    setAnalyzeError(null);
    setSavedScanId(null);
    setSaveError(null);
    setActiveTab('scanner');
  };

  const handleUpdateDisposition = async (
    scanId: string,
    disposition: UserDisposition,
    note: string,
  ) => {
    await updateScanDisposition(scanId, disposition, note);
  };

  const handleDeleteScan = async (scanId: string) => {
    await deleteScanRecord(scanId);
  };

  const breadcrumbLabel =
    activeTab === 'scanner'
      ? 'Threat Scanner'
      : activeTab === 'history'
        ? 'Scan History'
        : 'Dataset & API';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Left Workspace Sidebar */}
      <aside className="hidden md:flex w-64 shrink-0 bg-white border-r border-slate-200 flex-col justify-between">
        <div>
          <div className="h-16 px-6 flex items-center gap-2.5 border-b border-slate-200">
            <Shield className="w-5 h-5 text-blue-600 shrink-0" />
            <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
              SentinelMail
            </span>
          </div>

          <nav className="p-4 space-y-1" aria-label="Workspace navigation">
            <button
              type="button"
              onClick={() => setActiveTab('scanner')}
              className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'scanner'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <ShieldAlert className="w-4 h-4 shrink-0" />
              Threat Scanner
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('history')}
              className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'history'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <span className="flex items-center gap-3">
                <History className="w-4 h-4 shrink-0" />
                Scan History
              </span>
              {user && scans.length > 0 && (
                <span
                  className={`text-xs font-mono tabular-nums ${
                    activeTab === 'history' ? 'text-slate-300' : 'text-slate-400'
                  }`}
                >
                  {scans.length}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('dataset')}
              className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'dataset'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <Database className="w-4 h-4 shrink-0" />
              Dataset &amp; API
            </button>
          </nav>
        </div>

        {/* Account Footer in Sidebar */}
        <div className="p-4 border-t border-slate-200">
          {user ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2.5 min-w-0">
                {user.photoURL ? (
                  <img
                    src={user.photoURL}
                    alt={user.displayName ?? 'Analyst avatar'}
                    referrerPolicy="no-referrer"
                    className="w-8 h-8 rounded-full object-cover shrink-0 border border-slate-200"
                  />
                ) : (
                  <div className="w-8 h-8 rounded-full bg-slate-200 flex items-center justify-center text-xs font-semibold text-slate-700 shrink-0">
                    {(user.displayName ?? 'A').slice(0, 1).toUpperCase()}
                  </div>
                )}
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900 truncate">
                    {user.displayName ?? 'Analyst'}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">
                    {user.email}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={handleSignOut}
                className="w-full inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={handleSignIn}
              className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" />
              Sign in with Google
            </button>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: 3 zones separated by gap-8 */}
        <header className="h-16 bg-white border-b border-slate-200 px-6 lg:px-8 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line breadcrumb / wordmark */}
          <div className="text-sm font-semibold text-slate-900 whitespace-nowrap shrink-0">
            Workspace / {breadcrumbLabel}
          </div>

          {/* Zone 2: Clean single-line text navigation links */}
          <nav className="hidden sm:flex items-center gap-6 text-sm font-medium text-slate-600">
            <button
              type="button"
              onClick={() => setActiveTab('scanner')}
              className={`hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'scanner' ? 'text-slate-900 underline' : ''
              }`}
            >
              Scanner
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('history')}
              className={`hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'history' ? 'text-slate-900 underline' : ''
              }`}
            >
              History
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('dataset')}
              className={`hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'dataset' ? 'text-slate-900 underline' : ''
              }`}
            >
              Kaggle Corpus
            </button>
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="shrink-0">
            {user ? (
              <button
                type="button"
                onClick={() => {
                  handleResetScanner();
                  setActiveTab('scanner');
                }}
                className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                New Scan
              </button>
            ) : (
              <button
                type="button"
                onClick={handleSignIn}
                className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Sign in with Google
              </button>
            )}
          </div>
        </header>

        {authError && (
          <div className="mx-6 lg:mx-8 mt-4 p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700">
            {authError}
          </div>
        )}

        <main className="flex-1 p-6 lg:p-8 max-w-[1360px] w-full mx-auto">
          {activeTab === 'scanner' && (
            <ScannerWorkspace
              channel={channel}
              setChannel={setChannel}
              sender={sender}
              setSender={setSender}
              subject={subject}
              setSubject={setSubject}
              urls={urls}
              setUrls={setUrls}
              body={body}
              setBody={setBody}
              analysis={analysis}
              isAnalyzing={isAnalyzing}
              analyzeError={analyzeError}
              onAnalyze={handleAnalyze}
              onReset={handleResetScanner}
              isSignedIn={Boolean(user)}
              isSaving={isSaving}
              savedScanId={savedScanId}
              saveError={saveError}
              onSaveScan={handleSaveScan}
              onSignIn={handleSignIn}
            />
          )}

          {activeTab === 'history' && (
            <ScanHistoryView
              isSignedIn={Boolean(user)}
              authReady={authReady}
              scans={scans}
              loading={scansLoading}
              loadError={scansError}
              onSignIn={handleSignIn}
              onUpdateDisposition={handleUpdateDisposition}
              onDeleteScan={handleDeleteScan}
              onReopenInScanner={handleReopenInScanner}
              onGoToScanner={() => setActiveTab('scanner')}
            />
          )}

          {activeTab === 'dataset' && (
            <DatasetExplorerView onLoadSampleIntoScanner={handleLoadSample} />
          )}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AppShell />
    </ErrorBoundary>
  );
}
