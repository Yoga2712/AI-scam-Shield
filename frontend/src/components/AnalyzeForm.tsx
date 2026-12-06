"use client";

import React, { useRef, useState } from "react";
import {
  AlertCircle,
  Link2,
  MessageSquareWarning,
  RotateCcw,
  SearchCheck,
  Sparkles,
  Upload,
  X,
} from "lucide-react";
import { SAMPLE_TEST_CASES, type SampleTestCase } from "@/data/samples";

interface AnalyzeFormProps {
  message: string;
  url: string;
  screenshot: File | null;
  previewUrl: string | null;
  isLoading: boolean;
  error: string | null;
  onMessageChange: (val: string) => void;
  onUrlChange: (val: string) => void;
  onScreenshotChange: (file: File | null) => void;
  onSubmit: () => void;
  onSelectSample: (sample: SampleTestCase) => void;
  onReset: () => void;
}

export function AnalyzeForm({
  message,
  url,
  screenshot,
  previewUrl,
  isLoading,
  error,
  onMessageChange,
  onUrlChange,
  onScreenshotChange,
  onSubmit,
  onSelectSample,
  onReset,
}: AnalyzeFormProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);

  const handleFilePick = (file: File | null) => {
    setFileError(null);
    if (!file) {
      onScreenshotChange(null);
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      setFileError("Screenshot exceeds the 4 MB upload limit.");
      onScreenshotChange(null);
      return;
    }
    onScreenshotChange(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      handleFilePick(dropped);
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSubmit();
  };

  const hasAnyInput = Boolean(message.trim() || url.trim() || screenshot);

  return (
    <div className="space-y-4">
      {/* Sample Test Cases */}
      <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
        <div className="mb-2.5 flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-sky-600" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-600">
            Sample Test Cases (Click to Run)
          </h2>
        </div>
        <div className="flex flex-wrap gap-2">
          {SAMPLE_TEST_CASES.map((sample) => (
            <button
              key={sample.id}
              type="button"
              disabled={isLoading}
              onClick={() => onSelectSample(sample)}
              title={sample.description}
              data-testid={`sample-${sample.id}`}
              className="group inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-left text-xs font-medium text-slate-700 transition hover:border-sky-300 hover:bg-sky-50 hover:text-sky-900 disabled:opacity-50"
            >
              <span>{sample.label}</span>
              <span className="rounded bg-white px-1.5 py-0.5 text-[10px] font-semibold text-slate-500 border border-slate-200 group-hover:border-sky-200 group-hover:text-sky-700">
                {sample.badge}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* Submission Form */}
      <form
        onSubmit={handleFormSubmit}
        className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
      >
        {/* Message Input */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <label
              htmlFor="message-input"
              className="flex items-center gap-1.5 text-xs font-semibold text-slate-800"
            >
              <MessageSquareWarning className="h-4 w-4 text-slate-500" />
              Suspicious Message / Email Text
            </label>
            <span className="text-[11px] text-slate-400">{message.length} / 10,000</span>
          </div>
          <textarea
            id="message-input"
            rows={5}
            maxLength={10000}
            value={message}
            onChange={(e) => onMessageChange(e.target.value)}
            placeholder="Paste a suspicious SMS, email body, DM, or offer message here..."
            className="w-full rounded-xl border border-slate-200 bg-slate-50/50 p-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-sky-500/20"
          />
        </div>

        {/* URL Input */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <label
              htmlFor="url-input"
              className="flex items-center gap-1.5 text-xs font-semibold text-slate-800"
            >
              <Link2 className="h-4 w-4 text-slate-500" />
              Suspicious URL (Parsed Statically — Never Fetched)
            </label>
          </div>
          <input
            id="url-input"
            type="text"
            maxLength={2048}
            value={url}
            onChange={(e) => onUrlChange(e.target.value)}
            placeholder="https://example-login-verify.xyz/signin or hxxps://paypa1[.]com"
            className="w-full rounded-xl border border-slate-200 bg-slate-50/50 px-3 py-2.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-sky-500/20"
          />
        </div>

        {/* Screenshot Upload */}
        <div>
          <span className="mb-1.5 block text-xs font-semibold text-slate-800">
            Screenshot Upload (Optional — PNG, JPEG, WEBP up to 4 MB)
          </span>
          {!screenshot ? (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-5 text-center transition ${
                isDragging
                  ? "border-sky-500 bg-sky-50"
                  : "border-slate-200 bg-slate-50/50 hover:border-slate-300 hover:bg-slate-50"
              }`}
            >
              <Upload className="h-5 w-5 text-slate-400" />
              <p className="mt-1.5 text-xs font-medium text-slate-700">
                Drop a screenshot here or <span className="text-sky-600 underline">browse</span>
              </p>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Validated by magic bytes, image dimensions, and metadata
              </p>
            </div>
          ) : (
            <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3">
              <div className="flex min-w-0 items-center gap-3">
                {previewUrl && (
                  <img
                    src={previewUrl}
                    alt="Uploaded screenshot preview"
                    className="h-12 w-12 shrink-0 rounded-lg border border-slate-200 object-cover"
                  />
                )}
                <div className="min-w-0">
                  <p className="truncate text-xs font-semibold text-slate-800">{screenshot.name}</p>
                  <p className="text-[11px] text-slate-500">
                    {(screenshot.size / 1024).toFixed(1)} KB
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => handleFilePick(null)}
                aria-label="Remove screenshot"
                className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-200 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          <input
            ref={fileInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            className="hidden"
            data-testid="screenshot-file-input"
            onChange={(e) => handleFilePick(e.target.files?.[0] ?? null)}
          />
        </div>

        {/* Error Display */}
        {(fileError || error) && (
          <div
            role="alert"
            data-testid="analysis-error"
            className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <span>{fileError || error}</span>
          </div>
        )}

        {/* Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <button
            type="button"
            onClick={() => {
              setFileError(null);
              onReset();
            }}
            disabled={isLoading || (!hasAnyInput && !fileError)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Clear
          </button>

          <button
            type="submit"
            disabled={isLoading || !hasAnyInput}
            data-testid="analyze-submit-btn"
            className="inline-flex items-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-xs font-semibold text-white shadow-xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <SearchCheck className="h-4 w-4" />
            {isLoading ? "Analyzing..." : "Analyze for Scams"}
          </button>
        </div>
      </form>
    </div>
  );
}
