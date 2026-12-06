"use client";

import React, { useEffect, useState } from "react";
import { History, Lock, Shield, Trash2 } from "lucide-react";
import { AnalyzeForm } from "@/components/AnalyzeForm";
import { VerdictPanel } from "@/components/VerdictPanel";
import type { SampleTestCase } from "@/data/samples";
import type { AnalyzeResponse, ScanHistoryItem } from "@/types/analysis";

const HISTORY_KEY = "ai_scam_shield_history_v1";

function formatErrorDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0];
    if (first && typeof first === "object" && "msg" in first) {
      return String(first.msg);
    }
  }
  return "Request failed validation. Please verify your inputs and try again.";
}

export default function HomePage() {
  const [message, setMessage] = useState("");
  const [url, setUrl] = useState("");
  const [screenshot, setScreenshot] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [verdict, setVerdict] = useState<AnalyzeResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(HISTORY_KEY);
      if (saved) {
        setHistory(JSON.parse(saved) as ScanHistoryItem[]);
      }
    } catch {
      // Ignore storage parsing errors
    }
  }, []);

  useEffect(() => {
    if (!screenshot) {
      setPreviewUrl(null);
      return;
    }
    const objectUrl = URL.createObjectURL(screenshot);
    setPreviewUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [screenshot]);

  const saveToHistory = (label: string, result: AnalyzeResponse) => {
    const entry: ScanHistoryItem = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      label,
      verdict: result,
    };
    setHistory((prev) => {
      const next = [entry, ...prev].slice(0, 6);
      try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      } catch {
        // Ignore quota errors
      }
      return next;
    });
  };

  const runAnalysis = async (
    targetMessage: string,
    targetUrl: string,
    targetFile: File | null,
    labelHint?: string
  ) => {
    setError(null);
    setIsLoading(true);
    try {
      let response: Response;
      if (targetFile) {
        const formData = new FormData();
        if (targetMessage.trim()) formData.append("message", targetMessage);
        if (targetUrl.trim()) formData.append("url", targetUrl);
        formData.append("screenshot", targetFile);
        response = await fetch("/api/v1/analyze", {
          method: "POST",
          body: formData,
        });
      } else {
        response = await fetch("/api/v1/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            message: targetMessage.trim() ? targetMessage : null,
            url: targetUrl.trim() ? targetUrl : null,
          }),
        });
      }

      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        setError(formatErrorDetail(payload?.detail));
        return;
      }

      const parsed = payload as AnalyzeResponse;
      setVerdict(parsed);
      const fallbackLabel =
        labelHint ||
        targetUrl.trim() ||
        targetMessage.trim().slice(0, 48) ||
        targetFile?.name ||
        "Scan";
      saveToHistory(fallbackLabel, parsed);
    } catch {
      setError(
        "Unable to reach the AI Scam Shield backend API. Ensure FastAPI is running on port 8000."
      );
    } finally {
      setIsLoading(false);
    }
  };

  const handleSelectSample = (sample: SampleTestCase) => {
    setMessage(sample.message);
    setUrl(sample.url);
    setScreenshot(null);
    void runAnalysis(sample.message, sample.url, null, sample.label);
  };

  const handleReset = () => {
    setMessage("");
    setUrl("");
    setScreenshot(null);
    setError(null);
    setVerdict(null);
  };

  const handleClearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // Ignore
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Header */}
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-slate-900 text-white shadow-xs">
              <Shield className="h-5 w-5 text-sky-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-slate-900">
                AI Scam Shield
              </h1>
              <p className="text-xs text-slate-500">
                Detect, Explain &amp; Prevent Digital Scams
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-800">
            <Lock className="h-3.5 w-3.5" />
            <span>Safe Static URL Parser (Zero Outbound Fetching)</span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left Column: Inputs + Recent Scans */}
          <div className="space-y-6 lg:col-span-5">
            <AnalyzeForm
              message={message}
              url={url}
              screenshot={screenshot}
              previewUrl={previewUrl}
              isLoading={isLoading}
              error={error}
              onMessageChange={setMessage}
              onUrlChange={setUrl}
              onScreenshotChange={setScreenshot}
              onSubmit={() => void runAnalysis(message, url, screenshot)}
              onSelectSample={handleSelectSample}
              onReset={handleReset}
            />

            {history.length > 0 && (
              <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
                <div className="mb-3 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-slate-500" />
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-600">
                      Recent Scans
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={handleClearHistory}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-400 hover:text-rose-600"
                  >
                    <Trash2 className="h-3 w-3" />
                    Clear
                  </button>
                </div>
                <ul className="space-y-1.5">
                  {history.map((item) => (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => setVerdict(item.verdict)}
                        className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-left text-xs transition hover:border-slate-200 hover:bg-slate-100"
                      >
                        <span className="truncate font-medium text-slate-700">{item.label}</span>
                        <span className="shrink-0 font-mono text-[11px] font-bold uppercase text-slate-600">
                          {item.verdict.risk_level} ({item.verdict.risk_score})
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Right Column: Verdict Report */}
          <div className="lg:col-span-7">
            <VerdictPanel verdict={verdict} isLoading={isLoading} />
          </div>
        </div>
      </main>
    </div>
  );
}
