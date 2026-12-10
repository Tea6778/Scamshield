import { useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { ChevronRight, EyeOff } from 'lucide-react';
import { DesktopBuddyWidget } from './components/DesktopBuddyWidget';
import { ErrorBoundary } from './components/ErrorBoundary';
import { BENCHMARK_SAMPLES } from './data/phishingDataset';
import {
  auth,
  deleteScanRecord,
  saveScanToFirestore,
  signInWithGoogle,
  signOutUser,
  subscribeToUserScans,
  syncUserRecords,
} from './lib/firebase';
import type { AnalyzeApiResponse, SavedScanRecord } from './types/scan';

function AppShell() {
  const isWidgetOnly = useMemo(() => {
    if (typeof window === 'undefined') return false;
    const params = new URLSearchParams(window.location.search);
    return params.get('widget') === '1' || Boolean(window.electronBuddy?.isElectron);
  }, []);

  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [scans, setScans] = useState<SavedScanRecord[]>([]);

  // Optional desktop preview message so users in a browser tab can watch the small icon react immediately
  const [showSampleOnScreen, setShowSampleOnScreen] = useState(true);
  const [sampleIndex, setSampleIndex] = useState(0);

  useEffect(() => {
    if (isWidgetOnly) {
      document.documentElement.style.background = 'transparent';
      document.body.style.background = 'transparent';
    } else {
      document.documentElement.style.background = '#f1f5f9';
      document.body.style.background = '#f1f5f9';
    }
  }, [isWidgetOnly]);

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
      return;
    }

    const unsubscribe = subscribeToUserScans(
      uid,
      (items) => setScans(items),
      (err) => console.error('Scan history subscription error:', err),
    );
    return unsubscribe;
  }, [authReady, user?.uid]);

  const handleSignIn = async () => {
    await signInWithGoogle();
  };

  const handleSignOut = async () => {
    await signOutUser();
  };

  const handleSaveResult = async (payload: {
    body: string;
    sender: string;
    subject: string;
    analysis: AnalyzeApiResponse;
  }) => {
    if (!user) {
      throw new Error('Please sign in first.');
    }
    return saveScanToFirestore({
      uid: user.uid,
      channel: payload.analysis.channel || 'email',
      sender: payload.sender,
      subject: payload.subject,
      body: payload.body,
      urls: '',
      analysis: payload.analysis,
    });
  };

  const handleDeleteScan = async (scanId: string) => {
    await deleteScanRecord(scanId);
  };

  const activeSample = showSampleOnScreen ? BENCHMARK_SAMPLES[sampleIndex] : null;

  return (
    <div
      className={
        isWidgetOnly
          ? 'min-h-screen w-full bg-transparent'
          : 'min-h-screen w-full bg-slate-100 flex items-center justify-center p-6'
      }
    >
      {/* Calm Desktop Canvas Preview (omitted completely in Electron transparent widget mode) */}
      {!isWidgetOnly && (
        <div className="max-w-xl w-full space-y-4">
          {activeSample ? (
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs space-y-4">
              <div className="flex items-center justify-between gap-4 pb-3 border-b border-slate-100">
                <div className="min-w-0">
                  <div className="text-xs text-slate-500">
                    Sample Message on Screen · {activeSample.channel.toUpperCase()}
                  </div>
                  <div className="text-base font-semibold text-slate-900 truncate mt-0.5">
                    {activeSample.subject}
                  </div>
                  <div className="text-xs font-mono text-slate-500 truncate mt-0.5">
                    From: {activeSample.sender}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() =>
                      setSampleIndex((i) => (i + 1) % BENCHMARK_SAMPLES.length)
                    }
                    className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
                  >
                    Next Message
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowSampleOnScreen(false)}
                    aria-label="Hide sample message"
                    className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg transition-colors cursor-pointer"
                  >
                    <EyeOff className="w-4 h-4" />
                  </button>
                </div>
              </div>

              <p className="text-sm leading-relaxed text-slate-700 whitespace-pre-wrap break-words">
                {activeSample.body}
              </p>
            </div>
          ) : (
            <div className="text-center space-y-3 py-12">
              <p className="text-base font-medium text-slate-700">
                Click the small buddy icon in the bottom-right corner to watch your screen.
              </p>
              <button
                type="button"
                onClick={() => setShowSampleOnScreen(true)}
                className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors cursor-pointer"
              >
                Show a Sample Message to Test
              </button>
            </div>
          )}
        </div>
      )}

      {/* The Small Floating Buddy Icon */}
      <DesktopBuddyWidget
        isWidgetOnly={isWidgetOnly}
        isSignedIn={Boolean(user)}
        userEmail={user?.email}
        userName={user?.displayName}
        savedScans={scans}
        onSignIn={handleSignIn}
        onSignOut={handleSignOut}
        onSaveResult={handleSaveResult}
        onDeleteScan={handleDeleteScan}
        externalScanSignal={
          activeSample
            ? {
                id: activeSample.id,
                sender: activeSample.sender,
                subject: activeSample.subject,
                body: activeSample.body,
              }
            : null
        }
      />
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
