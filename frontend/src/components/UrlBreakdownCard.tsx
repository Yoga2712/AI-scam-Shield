"use client";

import React from "react";
import { Globe, Lock, ShieldAlert } from "lucide-react";
import type { UrlInspection } from "@/types/analysis";

interface UrlBreakdownCardProps {
  inspection: UrlInspection;
  title?: string;
}

export function UrlBreakdownCard({
  inspection,
  title = "Safe Static URL Anatomy",
}: UrlBreakdownCardProps) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-sky-700" />
          <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
        </div>
        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700 border border-emerald-200">
          <Lock className="h-3 w-3" />
          Zero Remote Fetch
        </span>
      </div>

      <div className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
        <div className="rounded-lg bg-slate-50 p-2.5">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Registrable Domain
          </span>
          <span className="mt-0.5 block break-all font-mono font-semibold text-slate-900">
            {inspection.registrable_domain}
          </span>
        </div>

        <div className="rounded-lg bg-slate-50 p-2.5">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Full Hostname
          </span>
          <span className="mt-0.5 block break-all font-mono text-slate-800">
            {inspection.decoded_hostname}
          </span>
        </div>

        <div className="rounded-lg bg-slate-50 p-2.5">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Scheme &amp; Port
          </span>
          <span className="mt-0.5 block font-mono text-slate-800">
            {inspection.scheme}://{inspection.port ? ` (port ${inspection.port})` : " (default)"}
          </span>
        </div>

        <div className="rounded-lg bg-slate-50 p-2.5">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-500">
            Path &amp; Query Keys
          </span>
          <span className="mt-0.5 block break-all font-mono text-slate-800">
            {inspection.path}
            {inspection.query_keys.length > 0
              ? ` ? [${inspection.query_keys.join(", ")}]`
              : ""}
          </span>
        </div>
      </div>

      {inspection.flags.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {inspection.flags.map((flag) => (
            <span
              key={flag}
              className="inline-flex items-center gap-1 rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[11px] text-amber-800"
            >
              <ShieldAlert className="h-3 w-3 shrink-0" />
              {flag}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
