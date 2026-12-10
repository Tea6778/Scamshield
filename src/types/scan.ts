export type ScanChannel = 'email' | 'sms' | 'chat';

export type ScanClassification = 'legitimate' | 'suspicious' | 'phishing';

export type ThreatCategory =
  | 'legitimate'
  | 'credential_phishing'
  | 'financial_scam'
  | 'business_email_compromise'
  | 'malware_delivery'
  | 'spam_solicitation';

export type UserDisposition =
  | 'unreviewed'
  | 'confirmed_threat'
  | 'false_positive'
  | 'quarantined';

export interface ExtractedUrlAssessment {
  url: string;
  assessment: string;
}

export interface AnalyzeRequestPayload {
  email_text: string;
  sender?: string;
  subject?: string;
  urls?: string;
  channel?: ScanChannel;
}

export interface AnalyzeApiResponse {
  risk_score: number;
  risk_emoji?: string;
  message_visible?: boolean;
  classification: ScanClassification;
  phishing_probability: number;
  confidence: number;
  threat_category: ThreatCategory;
  urgency_probability: number;
  severity_index: number | null;
  category_probabilities: Record<string, number> | null;
  summary: string;
  recommended_action: string;
  reaction_note?: string;
  detected_snippet?: string;
  indicators: string[];
  extracted_urls: ExtractedUrlAssessment[];
  dataset_match: string;
  channel: ScanChannel;
}

export function getRiskEmoji(classification: ScanClassification): string {
  if (classification === 'phishing') return '😱';
  if (classification === 'suspicious') return '😟';
  return '😊';
}

export interface SavedScanRecord {
  id: string;
  ownerId: string;
  channel: ScanChannel;
  sender: string;
  subject: string;
  body: string;
  urls: string;
  classification: ScanClassification;
  threatCategory: ThreatCategory;
  riskScore: number;
  phishingProbability: number;
  urgencyProbability: number;
  confidence: number;
  summary: string;
  recommendedAction: string;
  indicators: string[];
  datasetMatch: string;
  analystNote?: string;
  userDisposition: UserDisposition;
  createdAtMs: number;
  updatedAtMs: number;
}
