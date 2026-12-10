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
  image_base64?: unknown;
  mime_type?: unknown;
}

const SEVERITY_RUBRIC = [
  'Benign: Routine legitimate communication with no deceptive intent or anomalous signals.',
  'Low noise: Unsolicited newsletter or marketing message with no credential or financial lure.',
  'Suspicious: Ambiguous sender, unusual request, or unverified link requiring manual verification.',
  'High-risk scam: Clear social engineering, urgent financial pretext, or deceptive impersonation.',
  'Critical phishing: Active credential harvesting, lookalike domain, or malicious payload delivery.',
];

async function withRetry<T>(fn: () => Promise<T>, retries = 2): Promise<T> {
  let attempt = 0;
  while (true) {
    try {
      return await fn();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isTransient = msg.includes('503') || msg.includes('UNAVAILABLE');
      if (!isTransient || attempt >= retries) {
        throw err;
      }
      attempt += 1;
      await new Promise((r) => setTimeout(r, 700 * attempt));
    }
  }
}

async function handleAnalyze(req: express.Request, res: express.Response) {
  try {
    const payload = (req.body ?? {}) as AnalyzePayload;

    const rawImage =
      typeof payload.image_base64 === 'string' ? payload.image_base64.trim() : '';
    const cleanImageBase64 = rawImage.replace(/^data:image\/[a-zA-Z+]+;base64,/, '');
    const imageMimeType =
      payload.mime_type === 'image/png' || payload.mime_type === 'image/webp'
        ? payload.mime_type
        : 'image/jpeg';
    const isImageScan = cleanImageBase64.length > 0;

    if (isImageScan && cleanImageBase64.length > 8 * 1024 * 1024) {
      return res.status(400).json({ error: 'Screen capture image exceeds size limit.' });
    }

    const rawText =
      typeof payload.email_text === 'string'
        ? payload.email_text
        : typeof payload.body === 'string'
          ? payload.body
          : typeof payload.text === 'string'
            ? payload.text
            : '';

    const emailText = rawText.trim();
    if (!isImageScan && !emailText) {
      return res.status(400).json({ error: 'email_text or image_base64 is required.' });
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

    const decisionsInput = isImageScan
      ? [
          {
            type: 'text' as const,
            text:
              'Examine this desktop screen capture for any visible email, text message, or chat message. ' +
              'Evaluate whether any visible message is a phishing attempt, scam, or legitimate communication.\n',
          },
          {
            type: 'image' as const,
            data: cleanImageBase64,
            mime_type: imageMimeType,
            resolution: 'medium' as const,
          },
        ]
      : [
          {
            type: 'text' as const,
            text:
              'Evaluate the following message for phishing, social engineering, or scam indicators ' +
              'using threat patterns consistent with CEAS_08, Enron, Nazario, Nigerian_Fraud, Ling, and SpamAssassin corpora.\n' +
              JSON.stringify(structuredMessage),
          },
        ];

    const decisionsQuestions: Record<string, any> = {
      is_phishing_or_scam: {
        type: 'noul',
        instructions: isImageScan
          ? 'If a message or email is visible on the screen, is it a phishing attempt, financial scam, or malicious social engineering lure?'
          : 'Is this message a phishing attempt, financial scam, or malicious social engineering lure?',
        criteria: {
          true_description:
            'Impersonation, credential harvesting, advance-fee fraud, coercive urgency, suspicious lookalike URLs, or BEC wire pretext.',
          false_description:
            'Legitimate business, personal, or transactional communication without deceptive intent, or no threatening message visible.',
        },
      },
      threat_category: {
        type: 'choice',
        instructions: 'Select the primary threat classification for the message.',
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
        instructions: 'Rate the security risk severity on the ordered rubric.',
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
    };

    if (isImageScan) {
      decisionsQuestions.has_message_visible = {
        type: 'noul',
        instructions: 'Is there a readable email, SMS, or chat message visible in this screenshot?',
        criteria: {
          true_description: 'An email inbox, message window, SMS popup, or chat message with readable text is visible.',
          false_description: 'Only blank desktop, wallpaper, or unrelated graphics with no readable message.',
        },
      };
    }

    const decisionsPromise = withRetry(() =>
      decisionsAi.decisions.create({
        model: 'gemini-decision-1',
        input: decisionsInput,
        questions: decisionsQuestions,
      }),
    );

    const forensicsContents = isImageScan
      ? {
          parts: [
            {
              inlineData: {
                mimeType: imageMimeType,
                data: cleanImageBase64,
              },
            },
            {
              text:
                'Look at any email, SMS, or chat message visible on this desktop screen. ' +
                'Extract its apparent sender/subject/text snippet if visible, and write a warm, tiny, reassuring 1-sentence reaction and 1 simple action tip for an older adult.',
            },
          ],
        }
      : 'Perform a forensic phishing & scam analysis of this message and map it to the closest benchmark corpus pattern ' +
        'from naserabdullahalam/phishing-email-dataset (CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud, SpamAssasin, or SMS/Chat Threat).\n\n' +
        JSON.stringify(structuredMessage);

    const forensicsPromise = withRetry(() =>
      contentAi.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: forensicsContents,
        config: {
          systemInstruction:
            'You are a kind, cute desktop AI buddy helping older adults stay safe from email and text message scams. ' +
            'Write summary and recommendedAction in warm, gentle, plain everyday English using short sentences and zero technical jargon. ' +
            'Keep reactionNote under 14 words for a tiny speech bubble.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              summary: {
                type: Type.STRING,
                description: 'Warm, plain-English 1-2 sentence explanation suitable for an older adult.',
              },
              recommendedAction: {
                type: Type.STRING,
                description: 'One simple, clear next step in everyday language.',
              },
              reactionNote: {
                type: Type.STRING,
                description: 'Tiny friendly reaction line under 14 words for the buddy bubble.',
              },
              detectedSnippet: {
                type: Type.STRING,
                description: 'Short subject or first line of the visible message if scanning a screenshot.',
              },
              indicators: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: 'Up to 4 plain-language clues noticed in the message.',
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
                description: 'Links found in the message and a simple note on whether they look safe.',
              },
              datasetMatch: {
                type: Type.STRING,
                description: 'Closest corpus pattern from naserabdullahalam/phishing-email-dataset.',
              },
            },
            required: ['summary', 'recommendedAction', 'reactionNote', 'indicators', 'extractedUrls', 'datasetMatch'],
          },
        },
      }),
    ).catch(() => null);

    const [decisionResult, forensicResult] = await Promise.all([decisionsPromise, forensicsPromise]);

    if (!decisionResult.answers) {
      return res.status(400).json({
        error: 'Message could not be evaluated due to content safety constraints.',
        prompt_feedback: decisionResult.prompt_feedback ?? null,
      });
    }

    const visibleAns = decisionResult.answers.has_message_visible;
    const messageVisible =
      !isImageScan || (visibleAns?.type === 'noul' ? visibleAns.noul >= 0.45 : true);

    const phishingAns = decisionResult.answers.is_phishing_or_scam;
    const categoryAns = decisionResult.answers.threat_category;
    const severityAns = decisionResult.answers.risk_severity;
    const urgencyAns = decisionResult.answers.urgency_manipulation;

    const phishingProbability = phishingAns?.type === 'noul' ? phishingAns.noul : 0.5;
    const urgencyProbability = urgencyAns?.type === 'noul' ? urgencyAns.noul : 0.5;
    const confidence = phishingAns?.type === 'noul' ? phishingAns.confidence : 0.5;
    const normalizedSeverity =
      severityAns?.type === 'score' ? severityAns.score / (SEVERITY_RUBRIC.length - 1) : phishingProbability;

    const riskScore = messageVisible
      ? Math.max(
          0,
          Math.min(100, Math.round((phishingProbability * 0.65 + normalizedSeverity * 0.35) * 100)),
        )
      : 0;

    let classification: 'legitimate' | 'suspicious' | 'phishing' = 'legitimate';
    if (messageVisible) {
      if (phishingProbability >= 0.72 || riskScore >= 68) {
        classification = 'phishing';
      } else if (phishingProbability >= 0.35 || riskScore >= 35) {
        classification = 'suspicious';
      }
    }

    const riskEmoji = !messageVisible
      ? '👀'
      : classification === 'phishing'
        ? '😱'
        : classification === 'suspicious'
          ? '😟'
          : '😊';

    const threatCategory =
      categoryAns?.type === 'choice'
        ? categoryAns.choice
        : classification === 'legitimate'
          ? 'legitimate'
          : 'credential_phishing';

    let forensics: {
      summary: string;
      recommendedAction: string;
      reactionNote: string;
      detectedSnippet: string;
      indicators: string[];
      extractedUrls: { url: string; assessment: string }[];
      datasetMatch: string;
    } = {
      summary: !messageVisible
        ? 'I am watching your screen. Open an email or text message whenever you want me to check it.'
        : classification === 'phishing'
          ? 'Oh no, this message looks like a scam trying to trick you.'
          : classification === 'suspicious'
            ? 'Hmm, a few things here look unusual. Please double-check before replying.'
            : 'All good! This looks like a friendly, safe message.',
      recommendedAction: !messageVisible
        ? 'Open any message on your screen and I will react automatically.'
        : classification === 'phishing'
          ? 'Please do not click any links or reply. Delete this message right away.'
          : classification === 'suspicious'
            ? 'Call the person or company on a trusted number before doing anything.'
            : 'Nothing to worry about here.',
      reactionNote: !messageVisible
        ? 'Watching your screen...'
        : classification === 'phishing'
          ? 'Yikes! This looks like a scam!'
          : classification === 'suspicious'
            ? 'Hmm, please be careful with this one.'
            : 'Looks safe and friendly!',
      detectedSnippet: '',
      indicators: [],
      extractedUrls: [],
      datasetMatch: 'CEAS_08 / Enron Benchmark',
    };

    try {
      const parsed = forensicResult ? JSON.parse((forensicResult.text ?? '{}').trim()) : null;
      if (parsed && typeof parsed.summary === 'string') {
        forensics = {
          summary: messageVisible ? parsed.summary.slice(0, 1800) : forensics.summary,
          recommendedAction:
            messageVisible && typeof parsed.recommendedAction === 'string'
              ? parsed.recommendedAction.slice(0, 900)
              : forensics.recommendedAction,
          reactionNote:
            messageVisible && typeof parsed.reactionNote === 'string'
              ? parsed.reactionNote.slice(0, 140)
              : forensics.reactionNote,
          detectedSnippet:
            typeof parsed.detectedSnippet === 'string'
              ? parsed.detectedSnippet.slice(0, 240)
              : '',
          indicators:
            messageVisible && Array.isArray(parsed.indicators)
              ? parsed.indicators.filter((x: unknown) => typeof x === 'string').slice(0, 8)
              : [],
          extractedUrls:
            messageVisible && Array.isArray(parsed.extractedUrls)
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
      risk_score: riskScore,
      risk_emoji: riskEmoji,
      message_visible: messageVisible,
      classification,
      phishing_probability: Number(phishingProbability.toFixed(4)),
      confidence: Number(confidence.toFixed(4)),
      threat_category: threatCategory,
      urgency_probability: Number(urgencyProbability.toFixed(4)),
      severity_index: severityAns?.type === 'score' ? Number(severityAns.score.toFixed(3)) : null,
      category_probabilities: categoryAns?.type === 'choice' ? categoryAns.probabilities : null,
      summary: forensics.summary,
      recommended_action: forensics.recommendedAction,
      reaction_note: forensics.reactionNote,
      detected_snippet: forensics.detectedSnippet,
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
  app.use(express.json({ limit: '10mb' }));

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
  app.post('/analyze-screen', handleAnalyze);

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
