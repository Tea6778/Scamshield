import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import {
  BookmarkCheck,
  BookmarkPlus,
  ChevronDown,
  ChevronUp,
  FileUp,
  Mail,
  MessageSquare,
  Plus,
  RotateCcw,
  Smartphone,
} from 'lucide-react';
import { BENCHMARK_SAMPLES } from '../data/phishingDataset';
import {
  getRiskEmoji,
  type AnalyzeApiResponse,
  type ScanChannel,
} from '../types/scan';

export interface InboxMessageItem {
  id: string;
  channel: ScanChannel;
  sender: string;
  subject: string;
  urls: string;
  body: string;
  receivedAtLabel: string;
  status: 'pending' | 'scanning' | 'done' | 'error';
  analysis: AnalyzeApiResponse | null;
  error?: string;
}

interface ScannerWorkspaceProps {
  channel: ScanChannel;
  setChannel: (c: ScanChannel) => void;
  sender: string;
  setSender: (v: string) => void;
  subject: string;
  setSubject: (v: string) => void;
  urls: string;
  setUrls: (v: string) => void;
  body: string;
  setBody: (v: string) => void;
  analysis: AnalyzeApiResponse | null;
  setAnalysis: (a: AnalyzeApiResponse | null) => void;
  isAnalyzing: boolean;
  analyzeError: string | null;
  onAnalyzeText: (
    payload: {
      body: string;
      sender: string;
      subject: string;
      urls: string;
      channel: ScanChannel;
    },
    options?: { silent?: boolean },
  ) => Promise<AnalyzeApiResponse>;
  onReset: () => void;
  isSignedIn: boolean;
  isSaving: boolean;
  savedScanId: string | null;
  setSavedScanId: (id: string | null) => void;
  saveError: string | null;
  onSaveScan: () => Promise<void>;
  onSignIn: () => Promise<void>;
}

function extractUrlsFromText(text: string): string {
  const matches = text.match(/https?:\/\/[^\s<>"')\]]+/gi);
  if (!matches) return '';
  return Array.from(new Set(matches)).slice(0, 10).join(', ');
}

function parseEmlText(raw: string): {
  sender: string;
  subject: string;
  urls: string;
  body: string;
} {
  const normalized = raw.replace(/\r\n/g, '\n');
  const splitIndex = normalized.indexOf('\n\n');
  if (splitIndex === -1) {
    return {
      sender: '',
      subject: '',
      urls: extractUrlsFromText(normalized),
      body: normalized.slice(0, 20000),
    };
  }
  const headerBlock = normalized.slice(0, splitIndex);
  const bodyBlock = normalized.slice(splitIndex + 2).trim();
  const fromMatch = headerBlock.match(/^From:\s*(.+)$/im);
  const subjectMatch = headerBlock.match(/^Subject:\s*(.+)$/im);
  return {
    sender: fromMatch ? fromMatch[1].trim().slice(0, 256) : '',
    subject: subjectMatch ? subjectMatch[1].trim().slice(0, 300) : '',
    urls: extractUrlsFromText(bodyBlock),
    body: bodyBlock.slice(0, 20000),
  };
}

const INITIAL_INBOX: InboxMessageItem[] = BENCHMARK_SAMPLES.map((sample, index) => ({
  id: sample.id,
  channel: sample.channel,
  sender: sample.sender,
  subject: sample.subject,
  urls: sample.urls,
  body: sample.body,
  receivedAtLabel: index === 0 ? 'Just now' : index === 1 ? '12 min ago' : index === 2 ? '1 hr ago' : 'Earlier today',
  status: 'pending',
  analysis: null,
}));

function getEmojiTitle(emoji: string): string {
  if (emoji === '🚨') return 'Danger — Likely scam or phishing';
  if (emoji === '⚠️') return 'Be careful — Unusual signs';
  if (emoji === '✅') return 'Looks safe';
  return 'Checking message';
}

export function ScannerWorkspace({
  channel,
  setChannel,
  sender,
  setSender,
  subject,
  setSubject,
  urls,
  setUrls,
  body,
  setBody,
  analysis,
  setAnalysis,
  isAnalyzing,
  analyzeError,
  onAnalyzeText,
  onReset,
  isSignedIn,
  isSaving,
  savedScanId,
  setSavedScanId,
  saveError,
  onSaveScan,
  onSignIn,
}: ScannerWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [mode, setMode] = useState<'inbox' | 'paste'>('inbox');
  const [inbox, setInbox] = useState<InboxMessageItem[]>(INITIAL_INBOX);
  const [selectedInboxId, setSelectedInboxId] = useState<string>(INITIAL_INBOX[0].id);
  const [showExtraFields, setShowExtraFields] = useState(false);
  const [showMoreDetails, setShowMoreDetails] = useState(false);

  // Track last auto-scanned fingerprint in paste mode to avoid duplicate calls
  const lastScannedKeyRef = useRef<string>('');
  const autoScanTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const autoScanStartedRef = useRef<boolean>(false);

  // Automatically scan incoming inbox messages one by one when the workspace opens
  useEffect(() => {
    if (autoScanStartedRef.current) return;
    autoScanStartedRef.current = true;

    let cancelled = false;

    async function runAutoInboxScan() {
      for (const item of INITIAL_INBOX) {
        if (cancelled) break;
        setInbox((prev) =>
          prev.map((m) => (m.id === item.id ? { ...m, status: 'scanning' } : m)),
        );
        try {
          const result = await onAnalyzeText(
            {
              body: item.body,
              sender: item.sender,
              subject: item.subject,
              urls: item.urls,
              channel: item.channel,
            },
            { silent: true },
          );
          if (cancelled) break;
          setInbox((prev) =>
            prev.map((m) =>
              m.id === item.id ? { ...m, status: 'done', analysis: result } : m,
            ),
          );
        } catch (err) {
          if (cancelled) break;
          const msg = err instanceof Error ? err.message : 'Unable to check message';
          setInbox((prev) =>
            prev.map((m) =>
              m.id === item.id ? { ...m, status: 'error', error: msg } : m,
            ),
          );
        }
      }
    }

    void runAutoInboxScan();
    return () => {
      cancelled = true;
    };
  }, [onAnalyzeText]);

  // Keep parent form synced when user clicks an inbox message (for saving to Firestore)
  const selectedInboxMessage = inbox.find((m) => m.id === selectedInboxId) ?? inbox[0];

  useEffect(() => {
    if (mode !== 'inbox' || !selectedInboxMessage) return;
    setChannel(selectedInboxMessage.channel);
    setSender(selectedInboxMessage.sender);
    setSubject(selectedInboxMessage.subject);
    setUrls(selectedInboxMessage.urls);
    setBody(selectedInboxMessage.body);
    setAnalysis(selectedInboxMessage.analysis);
    setSavedScanId(null);
    setShowMoreDetails(false);
  }, [
    mode,
    selectedInboxMessage,
    setChannel,
    setSender,
    setSubject,
    setUrls,
    setBody,
    setAnalysis,
    setSavedScanId,
  ]);

  // Automatic debounced scan whenever user types or pastes in "Check a Message" mode
  useEffect(() => {
    if (mode !== 'paste') return;

    const trimmed = body.trim();
    if (trimmed.length < 15) {
      return;
    }

    const fingerprint = `${channel}::${sender.trim()}::${subject.trim()}::${urls.trim()}::${trimmed}`;
    if (fingerprint === lastScannedKeyRef.current) {
      return;
    }

    if (autoScanTimerRef.current) {
      clearTimeout(autoScanTimerRef.current);
    }

    autoScanTimerRef.current = setTimeout(() => {
      lastScannedKeyRef.current = fingerprint;
      void onAnalyzeText({
        body: trimmed,
        sender,
        subject,
        urls: urls || extractUrlsFromText(trimmed),
        channel,
      })
        .then((res) => {
          setAnalysis(res);
          setSavedScanId(null);
        })
        .catch(() => {
          // Error is surfaced by parent analyzeError state
        });
    }, 750);

    return () => {
      if (autoScanTimerRef.current) {
        clearTimeout(autoScanTimerRef.current);
      }
    };
  }, [mode, body, sender, subject, urls, channel, onAnalyzeText, setAnalysis, setSavedScanId]);

  const handleOpenPasteMode = () => {
    setMode('paste');
    lastScannedKeyRef.current = '';
    onReset();
    setShowMoreDetails(false);
  };

  const handleSelectInboxItem = (item: InboxMessageItem) => {
    setMode('inbox');
    setSelectedInboxId(item.id);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      const parsed = parseEmlText(content);
      setMode('paste');
      lastScannedKeyRef.current = '';
      setChannel('email');
      setSender(parsed.sender);
      setSubject(parsed.subject);
      setUrls(parsed.urls);
      setBody(parsed.body);
      setSavedScanId(null);
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const activeAnalysis = mode === 'inbox' ? selectedInboxMessage?.analysis ?? null : analysis;
  const activeIsScanning =
    mode === 'inbox'
      ? selectedInboxMessage?.status === 'scanning' || selectedInboxMessage?.status === 'pending'
      : isAnalyzing;
  const activeError =
    mode === 'inbox' ? selectedInboxMessage?.error ?? null : analyzeError;

  const activeEmoji = activeIsScanning
    ? '⏳'
    : activeAnalysis
      ? activeAnalysis.risk_emoji || getRiskEmoji(activeAnalysis.classification)
      : null;

  return (
    <div className="space-y-6">
      {/* Friendly Mode Bar */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            Your Automatic Message Helper
          </h1>
          <p className="text-base text-slate-600 mt-1">
            I automatically check every email and text message and place one emoji beside it to show the risk.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <input
            ref={fileInputRef}
            type="file"
            accept=".eml,.txt,.msg"
            onChange={handleFileChange}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileUp className="w-4 h-4" />
            Open Email File
          </button>

          <button
            type="button"
            onClick={mode === 'inbox' ? handleOpenPasteMode : () => setMode('inbox')}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            {mode === 'inbox' ? 'Check a Message I Received' : 'Back to My Messages'}
          </button>
        </div>
      </section>

      {/* Main 2-Column Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left Column: Protected Inbox List */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <h2 className="text-base font-semibold text-slate-900">
              Incoming Messages
            </h2>
            <span className="text-sm text-slate-500 whitespace-nowrap">
              ✅ Safe · ⚠️ Caution · 🚨 Scam
            </span>
          </div>

          <div className="divide-y divide-slate-100 flex-1 overflow-y-auto">
            {inbox.map((item) => {
              const isSelected = mode === 'inbox' && selectedInboxId === item.id;
              const emoji =
                item.status === 'scanning' || item.status === 'pending'
                  ? '⏳'
                  : item.analysis
                    ? item.analysis.risk_emoji || getRiskEmoji(item.analysis.classification)
                    : '⚠️';

              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelectInboxItem(item)}
                  className={`w-full text-left px-5 py-4 flex items-start gap-4 transition-colors cursor-pointer ${
                    isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                  }`}
                >
                  {/* Emoji-only risk marker */}
                  <span
                    role="img"
                    aria-label={getEmojiTitle(emoji)}
                    title={getEmojiTitle(emoji)}
                    className="text-2xl leading-none shrink-0 mt-0.5 select-none"
                  >
                    {emoji}
                  </span>

                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-base font-semibold text-slate-900 truncate">
                        {item.subject}
                      </span>
                      <span className="text-xs text-slate-500 whitespace-nowrap shrink-0">
                        {item.receivedAtLabel}
                      </span>
                    </div>
                    <div className="text-sm text-slate-600 truncate mt-0.5">
                      {item.sender}
                    </div>
                    <div className="text-sm text-slate-500 truncate mt-1">
                      {item.body.replace(/\s+/g, ' ').slice(0, 85)}...
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        {/* Right Column: Large Readable Viewer OR Auto-Checking Paste Box */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between">
          {mode === 'paste' ? (
            <div className="space-y-5 flex-1 flex flex-col">
              <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-100">
                <div>
                  <h2 className="text-lg font-semibold text-slate-900">
                    Paste or Type Any Message
                  </h2>
                  <p className="text-sm text-slate-600 mt-0.5">
                    As soon as you paste it below, I will check it automatically.
                  </p>
                </div>

                {/* Simple Channel Selector */}
                <div
                  role="tablist"
                  aria-label="Message type"
                  className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={channel === 'email'}
                    onClick={() => setChannel('email')}
                    className={`inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      channel === 'email'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <Mail className="w-4 h-4" />
                    Email
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={channel === 'sms'}
                    onClick={() => setChannel('sms')}
                    className={`inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      channel === 'sms'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <Smartphone className="w-4 h-4" />
                    Text
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={channel === 'chat'}
                    onClick={() => setChannel('chat')}
                    className={`inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      channel === 'chat'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <MessageSquare className="w-4 h-4" />
                    Chat
                  </button>
                </div>
              </div>

              <div>
                <textarea
                  id="auto-paste-body"
                  rows={7}
                  maxLength={20000}
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  placeholder="Paste the email or text message here..."
                  className="w-full px-4 py-3.5 text-base leading-relaxed bg-slate-50 border border-slate-200 rounded-xl text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 resize-y"
                />
                <div className="flex items-center justify-between mt-2">
                  <button
                    type="button"
                    onClick={() => setShowExtraFields((v) => !v)}
                    className="inline-flex items-center gap-1 text-sm text-slate-600 hover:text-slate-900 cursor-pointer"
                  >
                    {showExtraFields ? (
                      <ChevronUp className="w-4 h-4" />
                    ) : (
                      <ChevronDown className="w-4 h-4" />
                    )}
                    {showExtraFields ? 'Hide sender & subject' : 'Add sender or subject (optional)'}
                  </button>

                  {body.trim().length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        lastScannedKeyRef.current = '';
                        onReset();
                      }}
                      className="inline-flex items-center gap-1.5 text-sm text-slate-600 hover:text-slate-900 cursor-pointer"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      Clear text
                    </button>
                  )}
                </div>
              </div>

              {showExtraFields && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                  <input
                    type="text"
                    maxLength={256}
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    placeholder="Who sent it? (optional)"
                    className="w-full px-3.5 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  />
                  <input
                    type="text"
                    maxLength={300}
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    placeholder="Subject line (optional)"
                    className="w-full px-3.5 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  />
                </div>
              )}

              {/* Auto-Scan Emoji Result Box */}
              <div className="pt-4 border-t border-slate-100 mt-auto">
                {activeError && (
                  <div className="p-4 bg-red-50 border border-red-200 rounded-xl text-sm text-red-800">
                    {activeError}
                  </div>
                )}

                {!activeError && body.trim().length < 15 && (
                  <p className="text-base text-slate-500 py-4">
                    Paste at least a sentence above and I will automatically check it for you.
                  </p>
                )}

                {!activeError && body.trim().length >= 15 && activeIsScanning && (
                  <div className="flex items-center gap-4 p-5 bg-slate-50 border border-slate-200 rounded-xl">
                    <span className="text-4xl leading-none select-none" aria-label="Checking">
                      ⏳
                    </span>
                    <div className="text-base text-slate-700 font-medium">
                      Checking this message for you...
                    </div>
                  </div>
                )}

                {!activeError && !activeIsScanning && activeAnalysis && activeEmoji && (
                  <div className="p-5 bg-slate-50 border border-slate-200 rounded-xl space-y-4">
                    <div className="flex items-start gap-4">
                      <span
                        role="img"
                        aria-label={getEmojiTitle(activeEmoji)}
                        title={getEmojiTitle(activeEmoji)}
                        className="text-5xl leading-none shrink-0 select-none"
                      >
                        {activeEmoji}
                      </span>
                      <div className="space-y-2">
                        <p className="text-lg font-medium text-slate-900 leading-snug">
                          {activeAnalysis.summary}
                        </p>
                        <p className="text-base text-slate-700 leading-relaxed">
                          {activeAnalysis.recommended_action}
                        </p>
                      </div>
                    </div>

                    <div className="pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-3">
                      <button
                        type="button"
                        onClick={() => setShowMoreDetails((v) => !v)}
                        className="text-sm font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
                      >
                        {showMoreDetails ? 'Hide clues' : 'Why did I mark this?'}
                      </button>

                      {isSignedIn ? (
                        <button
                          type="button"
                          disabled={isSaving || Boolean(savedScanId)}
                          onClick={onSaveScan}
                          className={`inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg transition-colors cursor-pointer ${
                            savedScanId
                              ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                              : 'bg-slate-900 hover:bg-slate-800 text-white'
                          }`}
                        >
                          {savedScanId ? (
                            <>
                              <BookmarkCheck className="w-4 h-4" />
                              Saved
                            </>
                          ) : isSaving ? (
                            'Saving...'
                          ) : (
                            <>
                              <BookmarkPlus className="w-4 h-4" />
                              Save to History
                            </>
                          )}
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={onSignIn}
                          className="text-sm font-medium text-blue-600 hover:text-blue-700 cursor-pointer"
                        >
                          Sign in with Google to save
                        </button>
                      )}
                    </div>

                    {showMoreDetails && activeAnalysis.indicators.length > 0 && (
                      <ul className="pt-3 border-t border-slate-200 space-y-1.5 text-sm text-slate-700">
                        {activeAnalysis.indicators.map((clue, idx) => (
                          <li key={idx}>• {clue}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>
            </div>
          ) : (
            /* Inbox Selected Message View */
            selectedInboxMessage && (
              <div className="flex-1 flex flex-col justify-between space-y-5">
                <div className="space-y-5">
                  {/* Header with Emoji Risk Indicator */}
                  <div className="flex items-start gap-4 pb-5 border-b border-slate-200">
                    <span
                      role="img"
                      aria-label={getEmojiTitle(activeEmoji ?? '⏳')}
                      title={getEmojiTitle(activeEmoji ?? '⏳')}
                      className="text-5xl leading-none shrink-0 select-none mt-0.5"
                    >
                      {activeEmoji ?? '⏳'}
                    </span>

                    <div className="min-w-0 flex-1">
                      <h2 className="text-xl font-semibold text-slate-900 leading-snug">
                        {selectedInboxMessage.subject}
                      </h2>
                      <div className="text-sm text-slate-600 mt-1 break-all">
                        From: {selectedInboxMessage.sender} · {selectedInboxMessage.receivedAtLabel}
                      </div>
                    </div>
                  </div>

                  {/* Plain-Language Assistant Guidance */}
                  {activeIsScanning && (
                    <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl text-base text-slate-700">
                      ⏳ Checking this message automatically for you...
                    </div>
                  )}

                  {activeError && (
                    <div className="p-4 bg-red-50 border border-red-200 rounded-xl text-sm text-red-800">
                      {activeError}
                    </div>
                  )}

                  {!activeIsScanning && activeAnalysis && (
                    <div className="p-5 bg-slate-50 border border-slate-200 rounded-xl space-y-2.5">
                      <p className="text-base font-medium text-slate-900 leading-relaxed">
                        {activeAnalysis.summary}
                      </p>
                      <p className="text-base text-slate-700 leading-relaxed">
                        {activeAnalysis.recommended_action}
                      </p>

                      {activeAnalysis.indicators.length > 0 && (
                        <div className="pt-2">
                          <button
                            type="button"
                            onClick={() => setShowMoreDetails((v) => !v)}
                            className="text-sm font-medium text-blue-600 hover:text-blue-700 cursor-pointer"
                          >
                            {showMoreDetails ? 'Hide clues' : 'See why I flagged this'}
                          </button>
                          {showMoreDetails && (
                            <ul className="mt-2.5 space-y-1.5 text-sm text-slate-700">
                              {activeAnalysis.indicators.map((clue, idx) => (
                                <li key={idx}>• {clue}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Readable Message Body */}
                  <div className="pt-2">
                    <div className="text-xs font-semibold text-slate-500 mb-2">
                      Original Message
                    </div>
                    <div className="p-5 bg-white border border-slate-200 rounded-xl text-base leading-relaxed text-slate-800 whitespace-pre-wrap break-words max-h-[300px] overflow-y-auto">
                      {selectedInboxMessage.body}
                    </div>
                  </div>
                </div>

                {/* Save Action Footer */}
                <div className="pt-4 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
                  {saveError && <p className="text-sm text-red-600">{saveError}</p>}
                  <div className="ml-auto">
                    {isSignedIn ? (
                      <button
                        type="button"
                        disabled={!activeAnalysis || isSaving || Boolean(savedScanId)}
                        onClick={onSaveScan}
                        className={`inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-lg transition-colors cursor-pointer ${
                          savedScanId
                            ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                            : 'bg-slate-900 hover:bg-slate-800 text-white disabled:bg-slate-300'
                        }`}
                      >
                        {savedScanId ? (
                          <>
                            <BookmarkCheck className="w-4 h-4" />
                            Saved to History
                          </>
                        ) : isSaving ? (
                          'Saving...'
                        ) : (
                          <>
                            <BookmarkPlus className="w-4 h-4" />
                            Save to My History
                          </>
                        )}
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={onSignIn}
                        className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
                      >
                        Sign in with Google to Save
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )
          )}
        </section>
      </div>
    </div>
  );
}
