import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import {
  BookmarkCheck,
  BookmarkPlus,
  Eye,
  EyeOff,
  History,
  LogIn,
  LogOut,
  MessageSquareText,
  Monitor,
  Trash2,
  X,
} from 'lucide-react';
import {
  getRiskEmoji,
  type AnalyzeApiResponse,
  type SavedScanRecord,
} from '../types/scan';

declare global {
  interface Window {
    electronBuddy?: {
      isElectron: boolean;
      captureDesktopFrame: () => Promise<string | null>;
    };
  }
}

interface DesktopBuddyWidgetProps {
  isWidgetOnly: boolean;
  isSignedIn: boolean;
  userEmail?: string | null;
  userName?: string | null;
  savedScans: SavedScanRecord[];
  onSignIn: () => Promise<void>;
  onSignOut: () => Promise<void>;
  onSaveResult: (payload: {
    body: string;
    sender: string;
    subject: string;
    analysis: AnalyzeApiResponse;
  }) => Promise<string>;
  onDeleteScan: (scanId: string) => Promise<void>;
  onExternalResult?: (res: AnalyzeApiResponse | null) => void;
  externalScanSignal?: {
    id: string;
    sender: string;
    subject: string;
    body: string;
  } | null;
}

type BuddyMood = 'idle' | 'watching' | 'scanning' | 'safe' | 'caution' | 'danger' | 'error';

function moodFromResponse(res: AnalyzeApiResponse): BuddyMood {
  if (res.message_visible === false) return 'watching';
  if (res.classification === 'phishing') return 'danger';
  if (res.classification === 'suspicious') return 'caution';
  return 'safe';
}

function emojiForMood(mood: BuddyMood): string {
  switch (mood) {
    case 'safe':
      return '😊';
    case 'caution':
      return '😟';
    case 'danger':
      return '😱';
    case 'scanning':
      return '🧐';
    case 'watching':
      return '👀';
    case 'error':
      return '😵‍💫';
    default:
      return '🦉';
  }
}

function ringColorForMood(mood: BuddyMood): string {
  switch (mood) {
    case 'safe':
      return 'border-emerald-400 bg-emerald-50 shadow-emerald-500/20';
    case 'caution':
      return 'border-amber-400 bg-amber-50 shadow-amber-500/20';
    case 'danger':
      return 'border-red-500 bg-red-50 shadow-red-500/25';
    case 'scanning':
      return 'border-blue-400 bg-blue-50 shadow-blue-500/20';
    case 'watching':
      return 'border-sky-400 bg-sky-50 shadow-sky-500/15';
    case 'error':
      return 'border-slate-300 bg-slate-100 shadow-slate-500/10';
    default:
      return 'border-slate-200 bg-white shadow-slate-900/10';
  }
}

export function DesktopBuddyWidget({
  isWidgetOnly,
  isSignedIn,
  userEmail,
  userName,
  savedScans,
  onSignIn,
  onSignOut,
  onSaveResult,
  onDeleteScan,
  externalScanSignal,
}: DesktopBuddyWidgetProps) {
  const [mood, setMood] = useState<BuddyMood>('idle');
  const [latestResult, setLatestResult] = useState<AnalyzeApiResponse | null>(null);
  const [latestText, setLatestText] = useState<{
    sender: string;
    subject: string;
    body: string;
  }>({ sender: '', subject: '', body: '' });

  const [isWatchingScreen, setIsWatchingScreen] = useState(false);
  const [screenError, setScreenError] = useState<string | null>(null);
  const [isOpen, setIsOpen] = useState(false);
  const [activePopoverTab, setActivePopoverTab] = useState<'status' | 'paste' | 'saved'>('status');
  const [showBubble, setShowBubble] = useState(true);

  const [pasteInput, setPasteInput] = useState('');
  const [isSaving, setIsSaving] = useState(false);
  const [savedOk, setSavedOk] = useState(false);

  // Draggable position offset from bottom-right
  const [offset, setOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const dragRef = useRef<{
    dragging: boolean;
    moved: boolean;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
  }>({ dragging: false, moved: false, startX: 0, startY: 0, origX: 0, origY: 0 });

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanInFlightRef = useRef(false);
  const lastPasteRef = useRef('');

  const analyzeImageFrame = useCallback(async (base64Jpeg: string) => {
    if (scanInFlightRef.current) return;
    scanInFlightRef.current = true;
    setMood('scanning');
    setScreenError(null);
    try {
      const res = await fetch('/analyze-screen', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          image_base64: base64Jpeg,
          mime_type: 'image/jpeg',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Could not scan screen');
      }
      const typed = data as AnalyzeApiResponse;
      setLatestResult(typed);
      setLatestText({
        sender: 'Screen Capture',
        subject: typed.detected_snippet || 'Visible Desktop Message',
        body: typed.summary,
      });
      setMood(moodFromResponse(typed));
      setShowBubble(true);
      setSavedOk(false);
    } catch (err) {
      setScreenError(err instanceof Error ? err.message : 'Screen check failed.');
      setMood('error');
    } finally {
      scanInFlightRef.current = false;
    }
  }, []);

  const analyzeTextMessage = useCallback(
    async (payload: { sender: string; subject: string; body: string }) => {
      if (scanInFlightRef.current) return;
      scanInFlightRef.current = true;
      setMood('scanning');
      setScreenError(null);
      try {
        const res = await fetch('/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email_text: payload.body,
            sender: payload.sender,
            subject: payload.subject,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'Could not scan message');
        }
        const typed = data as AnalyzeApiResponse;
        setLatestResult(typed);
        setLatestText(payload);
        setMood(moodFromResponse(typed));
        setShowBubble(true);
        setSavedOk(false);
      } catch (err) {
        setScreenError(err instanceof Error ? err.message : 'Scan failed.');
        setMood('error');
      } finally {
        scanInFlightRef.current = false;
      }
    },
    [],
  );

  // React automatically whenever the optional desktop sample message changes
  useEffect(() => {
    if (!externalScanSignal || isWatchingScreen) return;
    void analyzeTextMessage({
      sender: externalScanSignal.sender,
      subject: externalScanSignal.subject,
      body: externalScanSignal.body,
    });
  }, [externalScanSignal, isWatchingScreen, analyzeTextMessage]);

  // Auto-scan pasted text after a brief pause
  useEffect(() => {
    const trimmed = pasteInput.trim();
    if (trimmed.length < 12 || trimmed === lastPasteRef.current) return;
    const timer = setTimeout(() => {
      lastPasteRef.current = trimmed;
      void analyzeTextMessage({
        sender: 'Pasted Message',
        subject: trimmed.slice(0, 80),
        body: trimmed,
      });
    }, 750);
    return () => clearTimeout(timer);
  }, [pasteInput, analyzeTextMessage]);

  const stopScreenWatch = useCallback(() => {
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setIsWatchingScreen(false);
    setMood('idle');
  }, []);

  const captureBrowserVideoFrame = useCallback(() => {
    const video = videoRef.current;
    if (!video || video.readyState < 2 || !video.videoWidth) return null;
    const maxW = 1024;
    const scale = Math.min(1, maxW / video.videoWidth);
    const canvas = document.createElement('canvas');
    canvas.width = Math.round(video.videoWidth * scale);
    canvas.height = Math.round(video.videoHeight * scale);
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const dataUrl = canvas.toDataURL('image/jpeg', 0.72);
    return dataUrl.replace(/^data:image\/jpeg;base64,/, '');
  }, []);

  const startScreenWatch = async () => {
    setScreenError(null);
    if (window.electronBuddy?.isElectron) {
      setIsWatchingScreen(true);
      setMood('watching');
      setShowBubble(true);
      return;
    }

    if (!navigator.mediaDevices?.getDisplayMedia) {
      setScreenError(
        'Your browser does not allow screen capture here. Use "Paste Message" or run the Electron desktop widget.',
      );
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({
        video: { frameRate: 1 },
        audio: false,
      });
      streamRef.current = stream;
      const [track] = stream.getVideoTracks();
      if (track) {
        track.onended = () => {
          stopScreenWatch();
        };
      }
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      setIsWatchingScreen(true);
      setMood('watching');
      setShowBubble(true);
      setIsOpen(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Screen sharing was cancelled.';
      setScreenError(
        msg.includes('Permission') || msg.includes('NotAllowed')
          ? 'Screen sharing permission was declined or blocked in this preview window. Try "Paste Message" or run in Electron!'
          : msg,
      );
    }
  };

  // Periodic automatic screen scanning loop while watching
  useEffect(() => {
    if (!isWatchingScreen) return;

    const runTick = async () => {
      if (scanInFlightRef.current) return;
      if (window.electronBuddy?.isElectron) {
        const frame = await window.electronBuddy.captureDesktopFrame();
        if (frame) await analyzeImageFrame(frame);
        return;
      }
      const frame = captureBrowserVideoFrame();
      if (frame) {
        await analyzeImageFrame(frame);
      }
    };

    const initialTimer = setTimeout(() => {
      void runTick();
    }, 900);

    const interval = setInterval(() => {
      void runTick();
    }, 10000);

    return () => {
      clearTimeout(initialTimer);
      clearInterval(interval);
    };
  }, [isWatchingScreen, analyzeImageFrame, captureBrowserVideoFrame]);

  useEffect(() => {
    return () => {
      stopScreenWatch();
    };
  }, [stopScreenWatch]);

  // Drag handlers for moving the small buddy icon around the desktop
  const handlePointerDown = (e: ReactPointerEvent<HTMLButtonElement>) => {
    dragRef.current = {
      dragging: true,
      moved: false,
      startX: e.clientX,
      startY: e.clientY,
      origX: offset.x,
      origY: offset.y,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: ReactPointerEvent<HTMLButtonElement>) => {
    if (!dragRef.current.dragging) return;
    const dx = e.clientX - dragRef.current.startX;
    const dy = e.clientY - dragRef.current.startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      dragRef.current.moved = true;
    }
    setOffset({
      x: dragRef.current.origX + dx,
      y: dragRef.current.origY + dy,
    });
  };

  const handlePointerUp = () => {
    const wasMoved = dragRef.current.moved;
    dragRef.current.dragging = false;
    if (!wasMoved) {
      setIsOpen((prev) => !prev);
    }
  };

  const handleSave = async () => {
    if (!latestResult || !latestText.body.trim()) return;
    setIsSaving(true);
    try {
      await onSaveResult({
        body: latestText.body,
        sender: latestText.sender,
        subject: latestText.subject,
        analysis: latestResult,
      });
      setSavedOk(true);
    } finally {
      setIsSaving(false);
    }
  };

  const currentEmoji = emojiForMood(mood);
  const bubbleText =
    mood === 'scanning'
      ? 'Checking your screen...'
      : mood === 'watching' && !latestResult?.message_visible
        ? 'Watching your screen!'
        : latestResult?.reaction_note ||
          (isWatchingScreen
            ? 'Watching your screen!'
            : 'Click me to watch your screen!');

  return (
    <div
      className="fixed bottom-6 right-6 z-50 flex flex-col items-end gap-3 select-none"
      style={{ transform: `translate3d(${offset.x}px, ${offset.y}px, 0)` }}
    >
      {/* Hidden video capture element */}
      <video ref={videoRef} muted playsInline className="hidden" />

      {/* Compact Popover Drawer (only when user clicks the small buddy icon) */}
      {isOpen && (
        <div className="w-[340px] max-w-[calc(100vw-2rem)] bg-white border border-slate-200 rounded-2xl shadow-xl overflow-hidden text-slate-900">
          {/* Compact Header */}
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between gap-2 bg-slate-50/70">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="text-2xl leading-none" role="img" aria-label="Buddy mood">
                {currentEmoji}
              </span>
              <span className="text-sm font-semibold text-slate-900 truncate">
                Sentinel Buddy
              </span>
            </div>
            <button
              type="button"
              onClick={() => setIsOpen(false)}
              aria-label="Close buddy menu"
              className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-200/70 rounded-lg transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* 3 Compact Tabs */}
          <div className="px-3 pt-2.5 pb-2 border-b border-slate-100 flex items-center gap-1">
            <button
              type="button"
              onClick={() => setActivePopoverTab('status')}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 text-xs font-medium rounded-lg transition-colors cursor-pointer ${
                activePopoverTab === 'status'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              <Monitor className="w-3.5 h-3.5" />
              Screen
            </button>
            <button
              type="button"
              onClick={() => setActivePopoverTab('paste')}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 text-xs font-medium rounded-lg transition-colors cursor-pointer ${
                activePopoverTab === 'paste'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              <MessageSquareText className="w-3.5 h-3.5" />
              Paste
            </button>
            <button
              type="button"
              onClick={() => setActivePopoverTab('saved')}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 text-xs font-medium rounded-lg transition-colors cursor-pointer ${
                activePopoverTab === 'saved'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              <History className="w-3.5 h-3.5" />
              Saved
            </button>
          </div>

          <div className="p-4 space-y-3.5 max-h-[360px] overflow-y-auto">
            {activePopoverTab === 'status' && (
              <>
                <div className="flex items-center gap-2">
                  {isWatchingScreen ? (
                    <button
                      type="button"
                      onClick={stopScreenWatch}
                      className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-red-600 hover:bg-red-700 rounded-xl transition-colors cursor-pointer"
                    >
                      <EyeOff className="w-4 h-4" />
                      Stop Watching Screen
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={startScreenWatch}
                      className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-xl transition-colors cursor-pointer"
                    >
                      <Eye className="w-4 h-4" />
                      Watch My Screen
                    </button>
                  )}
                </div>

                {screenError && (
                  <p className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg p-2.5 leading-relaxed">
                    {screenError}
                  </p>
                )}

                {latestResult ? (
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-xl space-y-2">
                    <div className="flex items-start gap-2.5">
                      <span className="text-3xl leading-none shrink-0" role="img" aria-label="Reaction">
                        {latestResult.risk_emoji || getRiskEmoji(latestResult.classification)}
                      </span>
                      <div className="space-y-1 min-w-0">
                        <p className="text-sm font-medium text-slate-900 leading-snug">
                          {latestResult.summary}
                        </p>
                        <p className="text-xs text-slate-600 leading-relaxed">
                          {latestResult.recommended_action}
                        </p>
                      </div>
                    </div>

                    {latestResult.message_visible !== false && (
                      <div className="pt-2 border-t border-slate-200 flex justify-end">
                        {isSignedIn ? (
                          <button
                            type="button"
                            disabled={isSaving || savedOk}
                            onClick={handleSave}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-200 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
                          >
                            {savedOk ? (
                              <>
                                <BookmarkCheck className="w-3.5 h-3.5 text-emerald-600" />
                                Saved
                              </>
                            ) : isSaving ? (
                              'Saving...'
                            ) : (
                              <>
                                <BookmarkPlus className="w-3.5 h-3.5" />
                                Save Reaction
                              </>
                            )}
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={onSignIn}
                            className="text-xs font-medium text-blue-600 hover:text-blue-700 cursor-pointer"
                          >
                            Sign in with Google to save
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="text-sm text-slate-600 leading-relaxed">
                    Turn on <strong>Watch My Screen</strong> and I will sit quietly in the corner and show a cute emoji reaction whenever a safe or risky message appears.
                  </p>
                )}

                {!isWidgetOnly && (
                  <div className="text-[11px] text-slate-500 pt-1">
                    😊 Safe · 😟 Careful · 😱 Scam · 👀 Watching
                  </div>
                )}
              </>
            )}

            {activePopoverTab === 'paste' && (
              <div className="space-y-3">
                <textarea
                  rows={4}
                  maxLength={20000}
                  value={pasteInput}
                  onChange={(e) => setPasteInput(e.target.value)}
                  placeholder="Paste any message or email here — I'll react automatically..."
                  className="w-full px-3 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-xl text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                />
                {latestResult && (
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-xl flex items-start gap-2.5">
                    <span className="text-3xl leading-none shrink-0" role="img" aria-label="Reaction">
                      {latestResult.risk_emoji || getRiskEmoji(latestResult.classification)}
                    </span>
                    <div className="text-xs text-slate-700 leading-relaxed">
                      <p className="font-semibold text-slate-900 mb-1">{latestResult.summary}</p>
                      <p>{latestResult.recommended_action}</p>
                    </div>
                  </div>
                )}
              </div>
            )}

            {activePopoverTab === 'saved' && (
              <div className="space-y-3">
                {!isSignedIn ? (
                  <div className="text-center py-4 space-y-3">
                    <p className="text-xs text-slate-600">
                      Sign in with Google to keep your saved emoji reactions.
                    </p>
                    <button
                      type="button"
                      onClick={onSignIn}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                    >
                      <LogIn className="w-3.5 h-3.5" />
                      Sign in with Google
                    </button>
                  </div>
                ) : (
                  <>
                    <div className="flex items-center justify-between text-xs text-slate-500 pb-2 border-b border-slate-100">
                      <span className="truncate">{userName || userEmail}</span>
                      <button
                        type="button"
                        onClick={onSignOut}
                        className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 cursor-pointer shrink-0"
                      >
                        <LogOut className="w-3 h-3" />
                        Sign out
                      </button>
                    </div>

                    {savedScans.length === 0 ? (
                      <p className="text-xs text-slate-500 py-3 text-center">
                        No saved reactions yet.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {savedScans.slice(0, 10).map((scan) => (
                          <div
                            key={scan.id}
                            className="p-2.5 bg-slate-50 border border-slate-200 rounded-lg flex items-start gap-2.5"
                          >
                            <span className="text-xl leading-none shrink-0" role="img" aria-label="Reaction">
                              {getRiskEmoji(scan.classification)}
                            </span>
                            <div className="min-w-0 flex-1">
                              <div className="text-xs font-medium text-slate-900 truncate">
                                {scan.subject || scan.body.slice(0, 48)}
                              </div>
                              <div className="text-[11px] text-slate-500 truncate">
                                {scan.summary}
                              </div>
                            </div>
                            <button
                              type="button"
                              onClick={() => onDeleteScan(scan.id)}
                              aria-label="Delete saved reaction"
                              className="p-1 text-slate-400 hover:text-red-600 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tiny Reaction Speech Bubble */}
      {!isOpen && showBubble && (
        <button
          type="button"
          onClick={() => setIsOpen(true)}
          className="max-w-[240px] bg-white border border-slate-200 rounded-2xl px-3.5 py-2 shadow-md text-left hover:bg-slate-50 transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-slate-800 leading-snug">
            {bubbleText}
          </p>
        </button>
      )}

      {/* The Small Floating Buddy Icon */}
      <button
        type="button"
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        aria-label={`Sentinel Buddy: ${bubbleText}`}
        title="Drag to move · Click to open"
        className={`w-20 h-20 rounded-full border-2 shadow-lg flex items-center justify-center transition-transform duration-200 hover:scale-105 active:scale-95 cursor-grab active:cursor-grabbing ${ringColorForMood(
          mood,
        )}`}
      >
        <span
          role="img"
          aria-hidden="true"
          className="text-4xl leading-none select-none"
        >
          {currentEmoji}
        </span>
      </button>
    </div>
  );
}
