import { GoogleGenAI, Type } from '@google/genai';
import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { BENCHMARK_SAMPLES, CORPUS_SOURCES, KAGGLE_DATASET_META } from './src/data/phishingDataset.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

function createDecisionsClient() {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured on the server.');
  }
  return new GoogleGenAI({
    apiKey,
    apiVersion: 'v1beta',
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function createContentClient() {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured on the server.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

interface AnalyzePayload {
  email_text?: unknown;
  text?: unknown;
  body?: unknown;
  subject?: unknown;
  sender?: unknown;
  urls?: unknown;
  channel?: unknown;
}

const SEVERITY_RUBRIC = [
  'Benign: Routine legitimate communication with no deceptive intent or anomalous signals.',
  'Low noise: Unsolicited newsletter or marketing message with no credential or financial lure.',
  'Suspicious: Ambiguous sender, unusual request, or unverified link requiring manual verification.',
  'High-risk scam: Clear social engineering, urgent financial pretext, or deceptive impersonation.',
  'Critical phishing: Active credential harvesting, lookalike domain, or malicious payload delivery.',
];

async function handleAnalyze(req: express.Request, res: express.Response) {
  try {
    const payload = (req.body ?? {}) as AnalyzePayload;
    const rawText =
      typeof payload.email_text === 'string'
        ? payload.email_text
        : typeof payload.body === 'string'
          ? payload.body
          : typeof payload.text === 'string'
            ? payload.text
            : '';

    const emailText = rawText.trim();
    if (!emailText) {
      return res.status(400).json({ error: 'email_text is required and cannot be empty.' });
    }
    if (emailText.length > 20000) {
      return res.status(400).json({ error: 'email_text exceeds the 20,000 character limit.' });
    }

    const sender = typeof payload.sender === 'string' ? payload.sender.trim().slice(0, 256) : '';
    const subject = typeof payload.subject === 'string' ? payload.subject.trim().slice(0, 300) : '';
    const urls = typeof payload.urls === 'string' ? payload.urls.trim().slice(0, 2000) : '';
    const channel =
      payload.channel === 'sms' || payload.channel === 'chat' || payload.channel === 'email'
        ? payload.channel
        : 'email';

    const structuredMessage = {
      channel,
      sender: sender || '(not specified)',
      subject: subject || '(not specified)',
      urls: urls || '(none extracted)',
      body: emailText,
    };

    const decisionsAi = createDecisionsClient();
    const contentAi = createContentClient();

    const decisionsPromise = decisionsAi.decisions.create({
      model: 'gemini-decision-1',
      input: [
        {
          type: 'text',
          text:
            'Evaluate the following message for phishing, social engineering, or scam indicators ' +
            'using threat patterns consistent with CEAS_08, Enron, Nazario, Nigerian_Fraud, Ling, and SpamAssassin corpora.\n' +
            JSON.stringify(structuredMessage),
        },
      ],
      questions: {
        is_phishing_or_scam: {
          type: 'noul',
          instructions: 'Is this message a phishing attempt, financial scam, or malicious social engineering lure?',
          criteria: {
            true_description:
              'Impersonation, credential harvesting, advance-fee fraud, coercive urgency, suspicious lookalike URLs, or BEC wire pretext.',
            false_description:
              'Legitimate business, personal, or transactional communication without deceptive intent.',
          },
        },
        threat_category: {
          type: 'choice',
          instructions: 'Select the primary threat classification for this message.',
          criteria: {
            legitimate: 'Normal safe message with no phishing or scam behavior.',
            credential_phishing: 'Attempts to steal passwords, MFA codes, or account logins via fake portals.',
            financial_scam: 'Advance-fee fraud, lottery/inheritance scams, fake delivery fees, or crypto scams.',
            business_email_compromise: 'Executive or vendor impersonation requesting urgent wire transfers or gift cards.',
            malware_delivery: 'Lures designed to make the recipient download or run an infected attachment or payload.',
            spam_solicitation: 'Unsolicited bulk marketing or nuisance commercial spam without direct credential theft.',
          },
        },
        risk_severity: {
          type: 'score',
          instructions: 'Rate the security risk severity of this message on the ordered rubric.',
          criteria: SEVERITY_RUBRIC,
        },
        urgency_manipulation: {
          type: 'noul',
          instructions: 'Does the message use artificial urgency, threats of account lock-out, or secrecy coercion?',
          criteria: {
            true_description: 'Pressures immediate action under threat of suspension, penalty, or secrecy.',
            false_description: 'Normal conversational or informational tone without coercive urgency.',
          },
        },
      },
    });

    const forensicsPromise = contentAi.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents:
        'Perform a forensic phishing & scam analysis of this message and map it to the closest benchmark corpus pattern ' +
        'from naserabdullahalam/phishing-email-dataset (CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud, SpamAssasin, or SMS/Chat Threat).\n\n' +
        JSON.stringify(structuredMessage),
      config: {
        systemInstruction:
          'You are a senior email security analyst. Extract concrete observable indicators, exact quoted suspicious phrases or domains, ' +
          'a concise 2-sentence verdict summary, and a practical recommended action. Be objective and precise.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: {
              type: Type.STRING,
              description: 'Concise 1-2 sentence forensic verdict explaining why the message is safe, suspicious, or phishing.',
            },
            recommendedAction: {
              type: Type.STRING,
              description: 'Clear practical step the recipient should take next.',
            },
            indicators: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: 'Up to 6 concrete observable indicators (sender mismatch, domain spoofing, urgency, clean domain, etc.).',
            },
            extractedUrls: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  url: { type: Type.STRING },
                  assessment: { type: Type.STRING },
                },
                required: ['url', 'assessment'],
              },
              description: 'URLs or domains found in the message and their risk assessment.',
            },
            datasetMatch: {
              type: Type.STRING,
              description: 'Closest corpus pattern from naserabdullahalam/phishing-email-dataset.',
            },
          },
          required: ['summary', 'recommendedAction', 'indicators', 'extractedUrls', 'datasetMatch'],
        },
      },
    });

    const [decisionResult, forensicResult] = await Promise.all([decisionsPromise, forensicsPromise]);

    if (!decisionResult.answers) {
      return res.status(400).json({
        error: 'Message could not be evaluated due to content safety constraints.',
        prompt_feedback: decisionResult.prompt_feedback ?? null,
      });
    }

    const phishingAns = decisionResult.answers.is_phishing_or_scam;
    const categoryAns = decisionResult.answers.threat_category;
    const severityAns = decisionResult.answers.risk_severity;
    const urgencyAns = decisionResult.answers.urgency_manipulation;

    const phishingProbability = phishingAns?.type === 'noul' ? phishingAns.noul : 0.5;
    const urgencyProbability = urgencyAns?.type === 'noul' ? urgencyAns.noul : 0.5;
    const confidence = phishingAns?.type === 'noul' ? phishingAns.confidence : 0.5;
    const normalizedSeverity =
      severityAns?.type === 'score' ? severityAns.score / (SEVERITY_RUBRIC.length - 1) : phishingProbability;

    const riskScore = Math.max(
      0,
      Math.min(100, Math.round((phishingProbability * 0.65 + normalizedSeverity * 0.35) * 100)),
    );

    let classification: 'legitimate' | 'suspicious' | 'phishing' = 'legitimate';
    if (phishingProbability >= 0.72 || riskScore >= 68) {
      classification = 'phishing';
    } else if (phishingProbability >= 0.35 || riskScore >= 35) {
      classification = 'suspicious';
    }

    const threatCategory =
      categoryAns?.type === 'choice'
        ? categoryAns.choice
        : classification === 'legitimate'
          ? 'legitimate'
          : 'credential_phishing';

    let forensics: {
      summary: string;
      recommendedAction: string;
      indicators: string[];
      extractedUrls: { url: string; assessment: string }[];
      datasetMatch: string;
    } = {
      summary: 'Analysis completed using calibrated decision scoring.',
      recommendedAction:
        classification === 'phishing'
          ? 'Do not click links or reply. Quarantine or delete the message immediately.'
          : classification === 'suspicious'
            ? 'Verify the sender out-of-band before clicking any links or sharing information.'
            : 'No deceptive indicators detected. Standard caution still applies.',
      indicators: [],
      extractedUrls: [],
      datasetMatch: 'CEAS_08 / Enron Benchmark',
    };

    try {
      const parsed = JSON.parse((forensicResult.text ?? '{}').trim());
      if (parsed && typeof parsed.summary === 'string') {
        forensics = {
          summary: parsed.summary.slice(0, 1800),
          recommendedAction:
            typeof parsed.recommendedAction === 'string'
              ? parsed.recommendedAction.slice(0, 900)
              : forensics.recommendedAction,
          indicators: Array.isArray(parsed.indicators)
            ? parsed.indicators.filter((x: unknown) => typeof x === 'string').slice(0, 8)
            : [],
          extractedUrls: Array.isArray(parsed.extractedUrls)
            ? parsed.extractedUrls
                .filter((u: unknown) => u && typeof (u as { url?: unknown }).url === 'string')
                .slice(0, 8)
            : [],
          datasetMatch:
            typeof parsed.datasetMatch === 'string'
              ? parsed.datasetMatch.slice(0, 120)
              : forensics.datasetMatch,
        };
      }
    } catch {
      // Keep structured decision summary if JSON parsing fails on optional enrichment
    }

    return res.json({
      // FastAPI-compatible core fields
      risk_score: riskScore,
      classification,
      phishing_probability: Number(phishingProbability.toFixed(4)),
      confidence: Number(confidence.toFixed(4)),
      // Extended forensic & Decision-1 fields
      threat_category: threatCategory,
      urgency_probability: Number(urgencyProbability.toFixed(4)),
      severity_index: severityAns?.type === 'score' ? Number(severityAns.score.toFixed(3)) : null,
      category_probabilities: categoryAns?.type === 'choice' ? categoryAns.probabilities : null,
      summary: forensics.summary,
      recommended_action: forensics.recommendedAction,
      indicators: forensics.indicators,
      extracted_urls: forensics.extractedUrls,
      dataset_match: forensics.datasetMatch,
      channel,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Unexpected server error during analysis.';
    const status =
      message.includes('GEMINI_API_KEY') || message.includes('PERMISSION_DENIED')
        ? 503
        : message.includes('RESOURCE_EXHAUSTED')
          ? 429
          : 500;
    return res.status(status).json({ error: message });
  }
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'SentinelMail', hasGeminiKey: Boolean(process.env.GEMINI_API_KEY) });
  });

  app.get('/api/dataset', (_req, res) => {
    res.json({
      meta: KAGGLE_DATASET_META,
      sources: CORPUS_SOURCES,
      samples: BENCHMARK_SAMPLES,
    });
  });

  app.get('/api/fastapi-spec', (_req, res) => {
    const baseDir = path.resolve(__dirname, 'fastapi_service');
    const readSafe = (fileName: string) => {
      const target = path.resolve(baseDir, fileName);
      if (!target.startsWith(baseDir + path.sep) || !fs.existsSync(target)) {
        return '';
      }
      return fs.readFileSync(target, 'utf8');
    };
    res.json({
      mainPy: readSafe('main.py'),
      trainModelPy: readSafe('train_model.py'),
      requirementsTxt: readSafe('requirements.txt'),
    });
  });

  app.post('/analyze', handleAnalyze);
  app.post('/api/analyze', handleAnalyze);

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelMail server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SentinelMail server:', err);
  process.exit(1);
});
