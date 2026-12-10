import { useEffect, useState } from 'react';
import { ArrowUpRight, Check, Copy, Database, Server } from 'lucide-react';
import {
  BENCHMARK_SAMPLES,
  CORPUS_SOURCES,
  KAGGLE_DATASET_META,
  type BenchmarkSample,
} from '../data/phishingDataset';

interface DatasetExplorerViewProps {
  onLoadSampleIntoScanner: (sample: BenchmarkSample) => void;
}

interface FastApiSpec {
  mainPy: string;
  trainModelPy: string;
  requirementsTxt: string;
}

export function DatasetExplorerView({
  onLoadSampleIntoScanner,
}: DatasetExplorerViewProps) {
  const [fastapiSpec, setFastapiSpec] = useState<FastApiSpec | null>(null);
  const [activeCodeTab, setActiveCodeTab] = useState<'main' | 'train' | 'req'>('main');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/fastapi-spec')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data) setFastapiSpec(data);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const activeSourceCode =
    activeCodeTab === 'main'
      ? fastapiSpec?.mainPy ?? ''
      : activeCodeTab === 'train'
        ? fastapiSpec?.trainModelPy ?? ''
        : fastapiSpec?.requirementsTxt ?? '';

  const handleCopyCode = async () => {
    if (!activeSourceCode) return;
    await navigator.clipboard.writeText(activeSourceCode);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-6">
      {/* Corpus Overview Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs text-slate-500">Benchmark Dataset</div>
          <div className="text-sm font-semibold font-mono text-slate-900 mt-1.5 truncate">
            {KAGGLE_DATASET_META.slug}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500">Total Indexed Emails</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {KAGGLE_DATASET_META.totalEmails.toLocaleString()}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500">Phishing &amp; Spam (Label 1)</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-600 mt-1">
            {KAGGLE_DATASET_META.phishingEmails.toLocaleString()}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs text-slate-500">Legitimate Baseline (Label 0)</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-600 mt-1">
            {KAGGLE_DATASET_META.legitimateEmails.toLocaleString()}
          </div>
        </div>
      </section>

      {/* Sub-Corpora Composition Table */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Database className="w-4 h-4 text-slate-600" />
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Multi-Corpus Schema &amp; Sub-Datasets
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Standardized columns: {KAGGLE_DATASET_META.columns.join(' · ')}
              </p>
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-5">Source File</th>
                <th className="py-2.5 px-5">Origin</th>
                <th className="py-2.5 px-5 text-right">Records</th>
                <th className="py-2.5 px-5 text-right">Phishing</th>
                <th className="py-2.5 px-5 text-right">Legitimate</th>
                <th className="py-2.5 px-5">Key Signals</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {CORPUS_SOURCES.map((src) => (
                <tr key={src.id} className="hover:bg-slate-50">
                  <td className="py-3 px-5 font-mono font-medium text-slate-900 whitespace-nowrap">
                    {src.fileName}
                  </td>
                  <td className="py-3 px-5 text-slate-700">
                    <div>{src.origin}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">{src.description}</div>
                  </td>
                  <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-900">
                    {src.totalRecords.toLocaleString()}
                  </td>
                  <td className="py-3 px-5 text-right font-mono tabular-nums text-red-600">
                    {src.phishingCount.toLocaleString()}
                  </td>
                  <td className="py-3 px-5 text-right font-mono tabular-nums text-emerald-600">
                    {src.legitimateCount.toLocaleString()}
                  </td>
                  <td className="py-3 px-5 text-slate-600">
                    {src.primarySignals.join(' · ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Two-Column Split: Benchmark Samples + FastAPI Service Code */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Benchmark Test Cases */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200">
            <h3 className="text-base font-semibold text-slate-900">
              Curated Evaluation Samples
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Load any benchmark message into the live Threat Scanner.
            </p>
          </div>
          <div className="divide-y divide-slate-100">
            {BENCHMARK_SAMPLES.map((sample) => (
              <div
                key={sample.id}
                className="p-4 flex items-start justify-between gap-3 hover:bg-slate-50"
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900">
                    {sample.title}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5 truncate">
                    {sample.corpusSource} · Label {sample.expectedLabel} (
                    {sample.expectedLabel === 1 ? 'Phishing / Scam' : 'Legitimate'})
                  </div>
                  <div className="text-[11px] font-mono text-slate-600 mt-1 truncate">
                    {sample.sender}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onLoadSampleIntoScanner(sample)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Load
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </section>

        {/* FastAPI Backend & KaggleHub Training Pipeline */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Server className="w-4 h-4 text-slate-600" />
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  FastAPI /analyze Service &amp; KaggleHub Trainer
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Live POST /analyze runs on this server via Gemini Decision 1; Python FastAPI companion included in fastapi_service/.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleCopyCode}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy File'}
            </button>
          </div>

          <div className="px-5 pt-3 border-b border-slate-200 flex items-center gap-4 text-xs">
            <button
              type="button"
              onClick={() => setActiveCodeTab('main')}
              className={`pb-2.5 font-medium border-b-2 transition-colors cursor-pointer ${
                activeCodeTab === 'main'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-900'
              }`}
            >
              fastapi_service/main.py
            </button>
            <button
              type="button"
              onClick={() => setActiveCodeTab('train')}
              className={`pb-2.5 font-medium border-b-2 transition-colors cursor-pointer ${
                activeCodeTab === 'train'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-900'
              }`}
            >
              fastapi_service/train_model.py
            </button>
            <button
              type="button"
              onClick={() => setActiveCodeTab('req')}
              className={`pb-2.5 font-medium border-b-2 transition-colors cursor-pointer ${
                activeCodeTab === 'req'
                  ? 'border-blue-600 text-blue-600'
                  : 'border-transparent text-slate-500 hover:text-slate-900'
              }`}
            >
              requirements.txt
            </button>
          </div>

          <pre className="p-5 text-xs font-mono leading-relaxed bg-slate-950 text-slate-100 overflow-x-auto max-h-[420px]">
            {activeSourceCode || 'Loading source file...'}
          </pre>
        </section>
      </div>
    </div>
  );
}
