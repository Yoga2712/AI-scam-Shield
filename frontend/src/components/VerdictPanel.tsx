"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileImage,
  Info,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { AnalyzeResponse, RiskLevel, ScamCategory } from "@/types/analysis";
import { UrlBreakdownCard } from "./UrlBreakdownCard";

interface VerdictPanelProps {
  verdict: AnalyzeResponse | null;
  isLoading: boolean;
}

const RISK_STYLES: Record<
  RiskLevel,
  {
    badge: string;
    bar: string;
    panelBorder: string;
    iconBg: string;
    label: string;
  }
> = {
  low: {
    badge: "bg-emerald-100 text-emerald-800 border-emerald-200",
    bar: "bg-emerald-500",
    panelBorder: "border-emerald-200",
    iconBg: "bg-emerald-100 text-emerald-700",
    label: "Low Risk",
  },
  medium: {
    badge: "bg-amber-100 text-amber-900 border-amber-200",
    bar: "bg-amber-500",
    panelBorder: "border-amber-200",
    iconBg: "bg-amber-100 text-amber-700",
    label: "Medium Risk",
  },
  high: {
    badge: "bg-orange-100 text-orange-900 border-orange-200",
    bar: "bg-orange-500",
    panelBorder: "border-orange-200",
    iconBg: "bg-orange-100 text-orange-700",
    label: "High Risk",
  },
  critical: {
    badge: "bg-rose-100 text-rose-900 border-rose-200",
    bar: "bg-rose-600",
    panelBorder: "border-rose-200",
    iconBg: "bg-rose-100 text-rose-700",
    label: "Critical Risk",
  },
};

const CATEGORY_LABELS: Record<ScamCategory, string> = {
  phishing: "Phishing",
  fake_offer: "Fake Offer / Giveaway",
  fraudulent_website: "Fraudulent Website",
  social_engineering: "Social Engineering",
  legitimate: "Legitimate / Safe",
  unknown: "Needs Context",
};

function RiskIcon({ level }: { level: RiskLevel }) {
  if (level === "low") return <ShieldCheck className="h-6 w-6" />;
  if (level === "critical") return <ShieldX className="h-6 w-6" />;
  return <ShieldAlert className="h-6 w-6" />;
}

export function VerdictPanel({ verdict, isLoading }: VerdictPanelProps) {
  const [copied, setCopied] = useState(false);

  const handleCopyJson = async () => {
    if (!verdict) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(verdict, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures in restricted environments
    }
  };

  if (isLoading) {
    return (
      <div className="flex min-h-[420px] flex-col items-center justify-center rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-xs">
        <div className="h-10 w-10 animate-spin rounded-full border-4 border-sky-200 border-t-sky-600" />
        <p className="mt-4 text-sm font-semibold text-slate-800">
          Inspecting message, static URL structure, and media signals...
        </p>
        <p className="mt-1 text-xs text-slate-500">
          No outbound HTTP requests are made to suspicious links.
        </p>
      </div>
    );
  }

  if (!verdict) {
    return (
      <div className="flex min-h-[420px] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-white/80 p-8 text-center">
        <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-sky-50 text-sky-700">
          <ShieldCheck className="h-6 w-6" />
        </div>
        <h2 className="mt-4 text-base font-semibold text-slate-900">
          Ready to Analyze Suspicious Content
        </h2>
        <p className="mt-2 max-w-md text-sm text-slate-600">
          Paste a suspicious email/SMS, enter a link, or upload a screenshot—or click one of the
          sample test cases to inspect the structured risk report.
        </p>
        <div className="mt-5 flex flex-wrap justify-center gap-2 text-xs text-slate-500">
          <span className="rounded-full bg-slate-100 px-3 py-1">Phishing &amp; Credential Traps</span>
          <span className="rounded-full bg-slate-100 px-3 py-1">Fake Offers &amp; Crypto Scams</span>
          <span className="rounded-full bg-slate-100 px-3 py-1">Safe Static URL Parsing</span>
        </div>
      </div>
    );
  }

  const style = RISK_STYLES[verdict.risk_level];
  const allUrls = [
    ...(verdict.url_inspection ? [verdict.url_inspection] : []),
    ...verdict.extracted_urls.filter(
      (u) => u.normalized_url !== verdict.url_inspection?.normalized_url
    ),
  ];

  return (
    <div className="space-y-4" data-testid="verdict-panel">
      {/* Top Summary Card */}
      <div className={`rounded-2xl border bg-white p-5 shadow-xs ${style.panelBorder}`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${style.iconBg}`}>
              <RiskIcon level={verdict.risk_level} />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span
                  data-testid="risk-level-badge"
                  className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-bold uppercase tracking-wide ${style.badge}`}
                >
                  {style.label}
                </span>
                <span
                  data-testid="scam-category-badge"
                  className="inline-flex items-center rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 text-xs font-semibold text-slate-800"
                >
                  {CATEGORY_LABELS[verdict.scam_category]}
                </span>
              </div>
              <p className="mt-2 text-sm leading-relaxed text-slate-700">{verdict.summary}</p>
            </div>
          </div>

          <button
            type="button"
            onClick={handleCopyJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600" />
                Copied JSON
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy JSON
              </>
            )}
          </button>
        </div>

        {/* Risk Score Bar */}
        <div className="mt-4">
          <div className="mb-1 flex items-center justify-between text-xs">
            <span className="font-medium text-slate-600">Risk Score</span>
            <span className="font-mono font-bold text-slate-900" data-testid="risk-score-value">
              {verdict.risk_score} / 100
            </span>
          </div>
          <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className={`h-full rounded-full transition-all duration-300 ${style.bar}`}
              style={{ width: `${Math.max(4, verdict.risk_score)}%` }}
            />
          </div>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <span>Engine: {verdict.analysis_mode}</span>
            <span>Analyzed: {new Date(verdict.analyzed_at).toLocaleTimeString()}</span>
          </div>
        </div>
      </div>

      {/* Risk Reasons */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 text-amber-600" />
          <h3 className="text-sm font-semibold text-slate-900">
            Specific Signals Found ({verdict.risk_reasons.length})
          </h3>
        </div>
        <ul className="space-y-2.5" data-testid="risk-reasons-list">
          {verdict.risk_reasons.map((reason, index) => {
            const sevStyle = RISK_STYLES[reason.severity];
            return (
              <li
                key={`${reason.signal}-${index}`}
                className="rounded-xl border border-slate-100 bg-slate-50/80 p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900">{reason.signal}</span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${sevStyle.badge}`}
                  >
                    {reason.severity}
                  </span>
                </div>
                <p className="mt-1 break-words font-mono text-xs text-slate-600">
                  {reason.evidence}
                </p>
              </li>
            );
          })}
        </ul>
      </div>

      {/* Actionable Steps */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-emerald-600" />
          <h3 className="text-sm font-semibold text-slate-900">Recommended Next Actions</h3>
        </div>
        <ol className="space-y-2" data-testid="actionable-steps-list">
          {verdict.actionable_steps.map((step, index) => (
            <li key={index} className="flex items-start gap-2.5 text-xs leading-relaxed text-slate-700">
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-sky-100 text-[11px] font-bold text-sky-800">
                {index + 1}
              </span>
              <span>{step}</span>
            </li>
          ))}
        </ol>
      </div>

      {/* Static URL Inspections */}
      {allUrls.map((urlItem, idx) => (
        <UrlBreakdownCard
          key={`${urlItem.normalized_url}-${idx}`}
          inspection={urlItem}
          title={idx === 0 && verdict.url_inspection ? "Safe Static URL Anatomy" : `Extracted URL #${idx + 1}`}
        />
      ))}

      {/* Screenshot Metadata Card */}
      {verdict.screenshot_inspection && (
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <div className="mb-2 flex items-center gap-2">
            <FileImage className="h-4 w-4 text-indigo-600" />
            <h3 className="text-sm font-semibold text-slate-900">Screenshot Inspection</h3>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
            <div className="rounded-lg bg-slate-50 p-2">
              <span className="block text-[11px] text-slate-500">Format</span>
              <span className="font-mono font-semibold text-slate-800">
                {verdict.screenshot_inspection.format}
              </span>
            </div>
            <div className="rounded-lg bg-slate-50 p-2">
              <span className="block text-[11px] text-slate-500">Resolution</span>
              <span className="font-mono font-semibold text-slate-800">
                {verdict.screenshot_inspection.width}x{verdict.screenshot_inspection.height}
              </span>
            </div>
            <div className="rounded-lg bg-slate-50 p-2">
              <span className="block text-[11px] text-slate-500">File Size</span>
              <span className="font-mono font-semibold text-slate-800">
                {(verdict.screenshot_inspection.size_bytes / 1024).toFixed(1)} KB
              </span>
            </div>
            <div className="rounded-lg bg-slate-50 p-2">
              <span className="block text-[11px] text-slate-500">SHA-256</span>
              <span className="font-mono font-semibold text-slate-800">
                {verdict.screenshot_inspection.sha256_prefix}
              </span>
            </div>
          </div>
          {verdict.screenshot_inspection.extracted_text && (
            <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
              <span className="block font-semibold text-slate-700">Extracted Text / Metadata:</span>
              <p className="mt-1 whitespace-pre-wrap font-mono text-slate-600">
                {verdict.screenshot_inspection.extracted_text}
              </p>
            </div>
          )}
          {verdict.screenshot_inspection.metadata_notes.length > 0 && (
            <ul className="mt-2.5 space-y-1 text-xs text-slate-600">
              {verdict.screenshot_inspection.metadata_notes.map((note, idx) => (
                <li key={idx} className="flex items-start gap-1.5">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
