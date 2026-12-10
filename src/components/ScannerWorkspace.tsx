import { useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  BookmarkCheck,
  BookmarkPlus,
  CheckCircle2,
  FileUp,
  Link2,
  Mail,
  MessageSquare,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { BENCHMARK_SAMPLES, type BenchmarkSample } from '../data/phishingDataset';
import type { AnalyzeApiResponse, ScanChannel } from '../types/scan';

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
  isAnalyzing: boolean;
  analyzeError: string | null;
  onAnalyze: () => Promise<void>;
  onReset: () => void;
  isSignedIn: boolean;
  isSaving: boolean;
  savedScanId: string | null;
  saveError: string | null;
  onSaveScan: () => Promise<void>;
  onSignIn: () => Promise<void>;
}

const THREAT_CATEGORY_LABELS: Record<string, string> = {
  legitimate: 'Legitimate Communication',
  credential_phishing: 'Credential Phishing',
  financial_scam: 'Financial / Advance-Fee Scam',
  business_email_compromise: 'Business Email Compromise',
  malware_delivery: 'Malware / Payload Lure',
  spam_solicitation: 'Unsolicited Spam',
};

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
  isAnalyzing,
  analyzeError,
  onAnalyze,
  onReset,
  isSignedIn,
  isSaving,
  savedScanId,
  saveError,
  onSaveScan,
  onSignIn,
}: ScannerWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedSampleId, setSelectedSampleId] = useState<string>('');

  const handleLoadSample = (sample: BenchmarkSample) => {
    setSelectedSampleId(sample.id);
    setChannel(sample.channel);
    setSender(sample.sender);
    setSubject(sample.subject);
    setUrls(sample.urls);
    setBody(sample.body);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      const parsed = parseEmlText(content);
      setChannel('email');
      if (parsed.sender) setSender(parsed.sender);
      if (parsed.subject) setSubject(parsed.subject);
      setUrls(parsed.urls);
      setBody(parsed.body);
      setSelectedSampleId('');
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleAutoExtractUrls = () => {
    const found = extractUrlsFromText(body);
    if (found) {
      setUrls(found);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    await onAnalyze();
  };

  const classificationStyle =
    analysis?.classification === 'phishing'
      ? {
          container: 'bg-red-50 border-red-200 text-red-900',
          icon: <AlertOctagon className="w-5 h-5 text-red-600 shrink-0" />,
          label: 'Phishing / Scam Detected',
          scoreColor: 'text-red-600',
        }
      : analysis?.classification === 'suspicious'
        ? {
            container: 'bg-amber-50 border-amber-200 text-amber-900',
            icon: <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0" />,
            label: 'Suspicious — Manual Verification Recommended',
            scoreColor: 'text-amber-600',
          }
        : {
            container: 'bg-emerald-50 border-emerald-200 text-emerald-900',
            icon: <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" />,
            label: 'Legitimate Message',
            scoreColor: 'text-emerald-600',
          };

  const sortedCategoryProbs = analysis?.category_probabilities
    ? Object.entries(analysis.category_probabilities)
        .sort(([, a], [, b]) => b - a)
        .slice(0, 4)
    : [];

  return (
    <div className="space-y-6">
      {/* Quick Corpus Sample Strip */}
      <section className="bg-white border border-slate-200 rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Benchmark Test Messages
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Load representative records modeled on naserabdullahalam/phishing-email-dataset or import an .eml file.
            </p>
          </div>
          <div className="flex items-center gap-2">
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
              className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileUp className="w-3.5 h-3.5" />
              Import .eml / .txt
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-6 gap-2.5">
          {BENCHMARK_SAMPLES.map((sample) => {
            const isSelected = selectedSampleId === sample.id;
            return (
              <button
                key={sample.id}
                type="button"
                onClick={() => handleLoadSample(sample)}
                className={`text-left px-3 py-2.5 rounded-lg border transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-slate-900 border-slate-900 text-white'
                    : 'bg-slate-50 border-slate-200 text-slate-800 hover:bg-slate-100'
                }`}
              >
                <div className="text-xs font-medium truncate">{sample.title}</div>
                <div
                  className={`text-[11px] mt-1 truncate ${
                    isSelected ? 'text-slate-300' : 'text-slate-500'
                  }`}
                >
                  {sample.corpusSource} · {sample.expectedLabel === 1 ? 'Threat' : 'Benign'}
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Main 2-Column Split: Input Form + AI Verdict Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left Column: Message Composer / Inspector */}
        <form
          onSubmit={handleSubmit}
          className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between"
        >
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-100">
              <div>
                <h1 className="text-lg font-semibold text-slate-900">
                  Message Inspector
                </h1>
                <p className="text-xs text-slate-500 mt-0.5">
                  Paste suspicious email headers, body text, SMS, or chat messages for analysis.
                </p>
              </div>

              {/* Channel Segmented Tabs */}
              <div
                role="tablist"
                aria-label="Message channel"
                className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={channel === 'email'}
                  onClick={() => setChannel('email')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    channel === 'email'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <Mail className="w-3.5 h-3.5" />
                  Email
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={channel === 'sms'}
                  onClick={() => setChannel('sms')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    channel === 'sms'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <Smartphone className="w-3.5 h-3.5" />
                  SMS
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={channel === 'chat'}
                  onClick={() => setChannel('chat')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    channel === 'chat'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <MessageSquare className="w-3.5 h-3.5" />
                  Chat
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="scan-sender"
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  Sender Address or Number
                </label>
                <input
                  id="scan-sender"
                  type="text"
                  maxLength={256}
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder="e.g. security@domain-check.com"
                  className="w-full px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                />
              </div>

              <div>
                <label
                  htmlFor="scan-subject"
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  Subject / Header Line
                </label>
                <input
                  id="scan-subject"
                  type="text"
                  maxLength={300}
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="e.g. Urgent: Verify your account access"
                  className="w-full px-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label
                  htmlFor="scan-urls"
                  className="block text-xs font-medium text-slate-700"
                >
                  Embedded URLs (optional)
                </label>
                <button
                  type="button"
                  onClick={handleAutoExtractUrls}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700 cursor-pointer"
                >
                  <Link2 className="w-3.5 h-3.5" />
                  Extract from body
                </button>
              </div>
              <input
                id="scan-urls"
                type="text"
                maxLength={2000}
                value={urls}
                onChange={(e) => setUrls(e.target.value)}
                placeholder="https://example-login-verify.com/session"
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label
                  htmlFor="scan-body"
                  className="block text-xs font-medium text-slate-700"
                >
                  Email or Message Content
                </label>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {body.length.toLocaleString()} / 20,000
                </span>
              </div>
              <textarea
                id="scan-body"
                required
                rows={11}
                maxLength={20000}
                value={body}
                onChange={(e) => setBody(e.target.value)}
                placeholder="Paste the full email or message body here..."
                className="w-full px-3.5 py-3 text-sm leading-relaxed bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 resize-y"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-5 mt-5 border-t border-slate-100">
            <button
              type="button"
              onClick={() => {
                setSelectedSampleId('');
                onReset();
              }}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" />
              Clear
            </button>

            <button
              type="submit"
              disabled={isAnalyzing || !body.trim()}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:bg-slate-300 disabled:cursor-not-allowed rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ShieldAlert className="w-4 h-4" />
              {isAnalyzing ? 'Analyzing Message...' : 'Analyze Message'}
            </button>
          </div>
        </form>

        {/* Right Column: Forensic Verdict Panel */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-6 flex flex-col">
          <div className="flex items-center justify-between pb-4 border-b border-slate-100">
            <div>
              <h2 className="text-lg font-semibold text-slate-900">
                Forensic Verdict
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Calibrated Decision 1 risk scoring &amp; indicator breakdown
              </p>
            </div>
            {analysis && (
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {analysis.channel.toUpperCase()}
              </span>
            )}
          </div>

          {analyzeError && (
            <div className="mt-5 p-4 bg-red-50 border border-red-200 rounded-lg text-sm text-red-800">
              <div className="font-semibold mb-1">Analysis Failed</div>
              <p className="text-xs leading-relaxed">{analyzeError}</p>
            </div>
          )}

          {isAnalyzing && (
            <div className="flex-1 flex flex-col gap-4 py-6 animate-pulse">
              <div className="h-14 bg-slate-100 rounded-lg" />
              <div className="grid grid-cols-2 gap-3">
                <div className="h-20 bg-slate-100 rounded-lg" />
                <div className="h-20 bg-slate-100 rounded-lg" />
                <div className="h-20 bg-slate-100 rounded-lg" />
                <div className="h-20 bg-slate-100 rounded-lg" />
              </div>
              <div className="h-24 bg-slate-100 rounded-lg" />
              <div className="h-32 bg-slate-100 rounded-lg" />
            </div>
          )}

          {!isAnalyzing && !analysis && !analyzeError && (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-12 px-4">
              <div className="w-12 h-12 rounded-xl bg-slate-100 flex items-center justify-center text-slate-500 mb-4">
                <ShieldCheck className="w-6 h-6" />
              </div>
              <h3 className="text-sm font-semibold text-slate-900">
                Ready to Evaluate
              </h3>
              <p className="text-xs text-slate-500 mt-2 max-w-xs leading-relaxed">
                Submit an email, SMS, or chat message on the left to receive a calibrated risk score (0–100), threat classification, and quoted evidence indicators.
              </p>
            </div>
          )}

          {!isAnalyzing && analysis && (
            <div className="flex-1 flex flex-col justify-between pt-5 space-y-5">
              <div className="space-y-5">
                {/* Classification Banner */}
                <div className={`p-4 border rounded-lg flex items-start gap-3 ${classificationStyle.container}`}>
                  <div className="mt-0.5">{classificationStyle.icon}</div>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-semibold">
                      {classificationStyle.label}
                    </div>
                    <div className="text-xs opacity-85 mt-1 flex flex-wrap items-center gap-1.5">
                      <span>{THREAT_CATEGORY_LABELS[analysis.threat_category] ?? analysis.threat_category}</span>
                      <span aria-hidden="true">·</span>
                      <span>{analysis.dataset_match}</span>
                    </div>
                  </div>
                </div>

                {/* Tabular Metrics Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-2 gap-3">
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                    <div className="text-xs text-slate-500">Risk Score</div>
                    <div className={`text-2xl font-semibold font-mono tabular-nums mt-1 ${classificationStyle.scoreColor}`}>
                      {analysis.risk_score}
                      <span className="text-xs font-normal text-slate-400"> / 100</span>
                    </div>
                  </div>

                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                    <div className="text-xs text-slate-500">Phishing Probability</div>
                    <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                      {(analysis.phishing_probability * 100).toFixed(1)}%
                    </div>
                  </div>

                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                    <div className="text-xs text-slate-500">Urgency / Coercion</div>
                    <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                      {(analysis.urgency_probability * 100).toFixed(1)}%
                    </div>
                  </div>

                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                    <div className="text-xs text-slate-500">Model Confidence</div>
                    <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
                      {(analysis.confidence * 100).toFixed(1)}%
                    </div>
                  </div>
                </div>

                {/* Threat Category Probabilities */}
                {sortedCategoryProbs.length > 0 && (
                  <div className="pt-4 border-t border-slate-100">
                    <div className="text-xs font-semibold text-slate-700 mb-2.5">
                      Category Distribution
                    </div>
                    <div className="space-y-2">
                      {sortedCategoryProbs.map(([key, prob]) => (
                        <div key={key} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-slate-600">
                              {THREAT_CATEGORY_LABELS[key] ?? key}
                            </span>
                            <span className="font-mono tabular-nums text-slate-900">
                              {(prob * 100).toFixed(1)}%
                            </span>
                          </div>
                          <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full ${
                                key === 'legitimate' ? 'bg-emerald-600' : 'bg-blue-600'
                              }`}
                              style={{ width: `${Math.max(2, Math.round(prob * 100))}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Summary & Action */}
                <div className="pt-4 border-t border-slate-100 space-y-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-700 mb-1">
                      Forensic Summary
                    </div>
                    <p className="text-xs text-slate-600 leading-relaxed">
                      {analysis.summary}
                    </p>
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-700 mb-1">
                      Recommended Action
                    </div>
                    <p className="text-xs text-slate-800 leading-relaxed font-medium">
                      {analysis.recommended_action}
                    </p>
                  </div>
                </div>

                {/* Observable Indicators */}
                {analysis.indicators.length > 0 && (
                  <div className="pt-4 border-t border-slate-100">
                    <div className="text-xs font-semibold text-slate-700 mb-2">
                      Observable Signals
                    </div>
                    <ul className="space-y-1.5">
                      {analysis.indicators.map((ind, idx) => (
                        <li
                          key={idx}
                          className="text-xs text-slate-600 leading-relaxed flex items-start gap-2"
                        >
                          <span className="text-slate-400 font-mono tabular-nums shrink-0">
                            {String(idx + 1).padStart(2, '0')}.
                          </span>
                          <span>{ind}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Extracted URLs */}
                {analysis.extracted_urls.length > 0 && (
                  <div className="pt-4 border-t border-slate-100">
                    <div className="text-xs font-semibold text-slate-700 mb-2">
                      URL Inspection
                    </div>
                    <div className="space-y-2">
                      {analysis.extracted_urls.map((u, idx) => (
                        <div
                          key={idx}
                          className="p-2.5 bg-slate-50 border border-slate-200 rounded-lg text-xs"
                        >
                          <div className="font-mono text-slate-900 break-all">
                            {u.url}
                          </div>
                          <div className="text-slate-600 mt-1">
                            {u.assessment}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Save to Firestore Footer Action */}
              <div className="pt-4 mt-4 border-t border-slate-100 space-y-2">
                {saveError && (
                  <p className="text-xs text-red-600">{saveError}</p>
                )}
                {isSignedIn ? (
                  <button
                    type="button"
                    disabled={isSaving || Boolean(savedScanId)}
                    onClick={onSaveScan}
                    className={`w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-lg transition-colors cursor-pointer ${
                      savedScanId
                        ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                        : 'bg-slate-900 hover:bg-slate-800 text-white'
                    }`}
                  >
                    {savedScanId ? (
                      <>
                        <BookmarkCheck className="w-4 h-4" />
                        Saved to Scan History
                      </>
                    ) : isSaving ? (
                      'Saving Record...'
                    ) : (
                      <>
                        <BookmarkPlus className="w-4 h-4" />
                        Save to Scan History
                      </>
                    )}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={onSignIn}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
                  >
                    Sign in with Google to Save Scan History
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
