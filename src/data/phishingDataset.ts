export interface DatasetCorpusSource {
  id: string;
  fileName: string;
  origin: string;
  totalRecords: number;
  phishingCount: number;
  legitimateCount: number;
  primarySignals: string[];
  description: string;
}

export interface BenchmarkSample {
  id: string;
  title: string;
  corpusSource: string;
  expectedLabel: 0 | 1;
  channel: 'email' | 'sms' | 'chat';
  sender: string;
  subject: string;
  urls: string;
  body: string;
}

export const KAGGLE_DATASET_META = {
  slug: 'naserabdullahalam/phishing-email-dataset',
  title: 'Phishing Email Dataset (Multi-Corpus Benchmark)',
  totalEmails: 82486,
  phishingEmails: 42891,
  legitimateEmails: 39595,
  columns: ['sender', 'receiver', 'date', 'subject', 'body', 'urls', 'label'],
  kaggleSnippet: `import kagglehub
from kagglehub import KaggleDatasetAdapter

df = kagglehub.load_dataset(
  KaggleDatasetAdapter.PANDAS,
  "naserabdullahalam/phishing-email-dataset",
  "phishing_email.csv",
)`,
};

export const CORPUS_SOURCES: DatasetCorpusSource[] = [
  {
    id: 'ceas_08',
    fileName: 'CEAS_08.csv',
    origin: 'CEAS 2008 Anti-Spam Challenge',
    totalRecords: 39154,
    phishingCount: 21842,
    legitimateCount: 17312,
    primarySignals: ['Spoofed financial headers', 'HTML obfuscation', 'Mismatched Reply-To'],
    description: 'Large-scale email corpus containing credential harvesting, fake banking alerts, and legitimate mailing list traffic.',
  },
  {
    id: 'enron',
    fileName: 'Enron.csv',
    origin: 'Enron Corporate Email Archive',
    totalRecords: 29767,
    phishingCount: 13976,
    legitimateCount: 15791,
    primarySignals: ['Internal corporate threads', 'Routine scheduling', 'Standard signature blocks'],
    description: 'Real-world corporate correspondence baseline paired with injected spam/phishing messages for enterprise false-positive calibration.',
  },
  {
    id: 'spam_assassin',
    fileName: 'SpamAssasin.csv',
    origin: 'Apache SpamAssassin Public Corpus',
    totalRecords: 5809,
    phishingCount: 1718,
    legitimateCount: 4091,
    primarySignals: ['Solicitation keywords', 'Bulk relay hops', 'Deceptive subject prefixes'],
    description: 'Benchmark ham and spam collection widely used to test header anomaly rules and lexical classifiers.',
  },
  {
    id: 'ling',
    fileName: 'Ling.csv',
    origin: 'Ling-Spam Academic Corpus',
    totalRecords: 2859,
    phishingCount: 458,
    legitimateCount: 2401,
    primarySignals: ['Academic listserv posts', 'Unsolicited commercial offers', 'Attachment lures'],
    description: 'Linguistics mailing-list archive mixed with unsolicited commercial and credential-lure emails.',
  },
  {
    id: 'nigerian_fraud',
    fileName: 'Nigerian_Fraud.csv',
    origin: '419 Advance-Fee Scam Archive',
    totalRecords: 3332,
    phishingCount: 3332,
    legitimateCount: 0,
    primarySignals: ['Advance-fee inheritance claims', 'Confidential wire requests', 'Unverified webmail reply-to'],
    description: 'Dedicated financial fraud and advance-fee social engineering corpus featuring urgent wire-transfer pretexts.',
  },
  {
    id: 'nazario',
    fileName: 'Nazario.csv',
    origin: 'Jose Nazario Phishing Corpus',
    totalRecords: 1565,
    phishingCount: 1565,
    legitimateCount: 0,
    primarySignals: ['Brand impersonation', 'Lookalike login domains', 'Account suspension threats'],
    description: 'High-signal targeted credential phishing archive imitating PayPal, eBay, banks, and cloud identity providers.',
  },
];

export const BENCHMARK_SAMPLES: BenchmarkSample[] = [
  {
    id: 'sample_nazario_01',
    title: 'Account Suspension Credential Lure',
    corpusSource: 'Nazario.csv',
    expectedLabel: 1,
    channel: 'email',
    sender: 'security-notice@micros0ft-verify-support.com',
    subject: 'URGENT: Unusual sign-in activity detected — verify within 12 hours',
    urls: 'https://micros0ft-verify-support.com/auth/login-confirm?session=89231',
    body: `Dear Valued Customer,

We detected multiple unauthorized login attempts on your enterprise mailbox from an unrecognized IP address (185.220.101.44). To prevent permanent suspension of your account and loss of stored messages, you must confirm your identity immediately.

Click below to validate your credentials within 12 hours:
https://micros0ft-verify-support.com/auth/login-confirm?session=89231

Failure to complete verification will result in automatic lock-out.

Account Security Team`,
  },
  {
    id: 'sample_nigerian_01',
    title: 'Confidential Escrow Wire Solicitation',
    corpusSource: 'Nigerian_Fraud.csv',
    expectedLabel: 1,
    channel: 'email',
    sender: 'barrister.k.mensah@consultant-mail.org',
    subject: 'STRICTLY CONFIDENTIAL: Unclaimed Beneficiary Funds ($14.8M USD)',
    urls: '',
    body: `Attention Dear Friend,

I am contacting you in strict confidence regarding an unclaimed deposit of Fourteen Million Eight Hundred Thousand US Dollars ($14,800,000.00) held in our reserve trust department. The deceased client shared your surname and left no registered next-of-kin.

If you agree to act as the foreign beneficiary partner, you will receive 40% of the total sum. Please reply privately with your full legal name, direct phone number, and banking routing details so I can file the clearance affidavit before Friday.

Do not discuss this transaction with anyone.

Regards,
Barrister K. Mensah`,
  },
  {
    id: 'sample_bec_01',
    title: 'Executive Wire Transfer Pretext (BEC)',
    corpusSource: 'CEAS_08.csv',
    expectedLabel: 1,
    channel: 'email',
    sender: 'ceo.office.urgent@gmail.com',
    subject: 'Quick favor — confidential vendor wire before 3 PM',
    urls: '',
    body: `Hi,

Are you at your desk? I'm tied up in an acquisition board meeting and cannot take calls right now. We need to settle an urgent legal retainer for a confidential partner today before 3:00 PM EST.

Please process an international wire of $28,450 and confirm once initiated so I can send over the updated invoice reference. Keep this strictly between us until the announcement goes out tomorrow.

Sent from my mobile device`,
  },
  {
    id: 'sample_enron_01',
    title: 'Quarterly Engineering Architecture Sync',
    corpusSource: 'Enron.csv',
    expectedLabel: 0,
    channel: 'email',
    sender: 'maya.patel@northstar-logistics.com',
    subject: 'Updated Q4 capacity forecast & Thursday agenda',
    urls: 'https://intranet.northstar-logistics.com/planning/q4-capacity',
    body: `Hi team,

Ahead of Thursday's 10:00 AM architecture review, I uploaded the revised Q4 capacity spreadsheets to the internal SharePoint portal. Please take a look at the regional bandwidth estimates on tab 3 and add any comments before Wednesday afternoon.

Agenda items:
1. Database failover drill metrics from last Tuesday
2. Regional warehouse API latency targets
3. Holiday on-call rotation signups

Let me know if you need any permissions adjusted on the folder.

Best,
Maya Patel
Principal Infrastructure Lead`,
  },
  {
    id: 'sample_sms_01',
    title: 'Parcel Delivery Fee Smishing SMS',
    corpusSource: 'SMS Threat Pattern',
    expectedLabel: 1,
    channel: 'sms',
    sender: '+1 (415) 890-4412',
    subject: 'SMS Delivery Alert',
    urls: 'https://usps-redelivery-fee-track.top/pay',
    body: `USPS Notice: Your package #US9482710 could not be delivered due to an incomplete postal address. Confirm your address and pay the $1.99 redelivery fee within 24h at https://usps-redelivery-fee-track.top/pay or it will be returned.`,
  },
  {
    id: 'sample_chat_01',
    title: 'Legitimate Colleague Slack / Chat Handoff',
    corpusSource: 'Enron / Corporate Baseline',
    expectedLabel: 0,
    channel: 'chat',
    sender: '@daniel.cho (Internal Workspace)',
    subject: 'Staging deploy verification',
    urls: '',
    body: `Hey! Just finished running the integration suite against staging build 412. All 48 tests passed, and the latency p95 stayed under 120ms. Whenever you're ready, feel free to approve the release PR in GitHub.`,
  },
];
