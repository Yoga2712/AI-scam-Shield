export type RiskLevel = "low" | "medium" | "high" | "critical";

export type ScamCategory =
  | "phishing"
  | "fake_offer"
  | "fraudulent_website"
  | "social_engineering"
  | "legitimate"
  | "unknown";

export interface RiskReason {
  signal: string;
  severity: RiskLevel;
  category: string;
  evidence: string;
}

export interface UrlInspection {
  raw_input: string;
  normalized_url: string;
  scheme: string;
  hostname: string;
  registrable_domain: string;
  subdomains: string[];
  port: number | null;
  path: string;
  query_keys: string[];
  is_ip_literal: boolean;
  is_private_or_local: boolean;
  is_punycode: boolean;
  decoded_hostname: string;
  is_shortener: boolean;
  has_credentials_in_url: boolean;
  flags: string[];
  fetched_remotely: false;
}

export interface ScreenshotInspection {
  filename: string;
  content_type: string;
  format: string;
  width: number;
  height: number;
  size_bytes: number;
  sha256_prefix: string;
  extracted_text: string | null;
  metadata_notes: string[];
  visual_signals: string[];
}

export interface AnalyzeResponse {
  risk_level: RiskLevel;
  risk_score: number;
  scam_category: ScamCategory;
  summary: string;
  risk_reasons: RiskReason[];
  actionable_steps: string[];
  url_inspection: UrlInspection | null;
  extracted_urls: UrlInspection[];
  screenshot_inspection: ScreenshotInspection | null;
  analysis_mode: string;
  analyzed_at: string;
}

export interface ScanHistoryItem {
  id: string;
  label: string;
  verdict: AnalyzeResponse;
}
