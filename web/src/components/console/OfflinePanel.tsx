"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { CodeBlock } from "@/components/ui/CodeBlock";
import { Button } from "@/components/ui/Button";
import { API_URL } from "@/lib/api/client";
import { ROUTES } from "@/lib/constants/routes";

const clock = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

/** The backend is not reachable: say so once, show how to start it, and offer the recorded run only when one exists. */
export function OfflinePanel({ lastCheck, recording, onPlay, playError }: { lastCheck: number | null; recording: { label: string } | null; onPlay: () => void; playError: string | null }) {
  const [, tick] = useState(0);
  useEffect(() => { const id = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(id); }, []);
  return (
    <div className="pane-scroll min-h-0 flex-1 overflow-auto">
      <div className="mx-auto max-w-[44rem] px-6 py-14">
        <h2 className="text-[1.75rem] font-semibold leading-tight">The backend is not running</h2>
        <p className="mt-3 max-w-[56ch] text-fg-2">
          The console shows DIDA&apos;s decisions as they happen, so it needs the backend on {API_URL.replace(/^https?:\/\//, "")}. Start it from
          the project folder:
        </p>
        <div className="mt-5"><CodeBlock code="python main.py" label="Terminal" /></div>
        <p className="mt-4 text-[0.9375rem] text-fg-2">
          This page connects by itself when the backend is up (checked every 5 s).
          <span className="mono mt-1 block text-[0.8125rem] text-fg-3">{lastCheck ? `Last check ${clock(lastCheck)}.` : "Checking now."}</span>
        </p>
        <div className="mt-8 flex flex-wrap items-center gap-3 border-t border-line pt-6">
          {recording && <Button variant="secondary" onClick={onPlay}>Play the recorded run ({recording.label})</Button>}
          <Link href={ROUTES.architecture} className="text-link text-[0.9375rem]">How the layers work</Link>
        </div>
        {recording && <p className="mt-3 max-w-[60ch] text-[0.8125rem] text-fg-3">A recording of a real backend run, played back under a &quot;not live&quot; bar. It is never shown as live.</p>}
        {playError && <p role="alert" className="mt-3 text-[0.875rem] font-semibold">{playError}</p>}
      </div>
    </div>
  );
}
