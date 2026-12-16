"use client";
import { useEffect, useRef, useState } from "react";
import { DownloadSimple, MagnifyingGlass, PencilSimple, Trash } from "@phosphor-icons/react";
import clsx from "clsx";
import { useChat } from "@/lib/state/chat-store";

const when = (t: number) => {
  const d = new Date(t * 1000), now = new Date();
  return d.toDateString() === now.toDateString() ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleDateString([], { month: "short", day: "numeric" });
};

/** A file name made from a chat title. */
const fileName = (title: string) => (title.replace(/[^\w\- ]+/g, "").trim().replace(/\s+/g, "-").slice(0, 60) || "chat") + ".md";

/** Saved conversations of this browser. They live on the server, signed, so a restart does not lose them. */
export function ChatHistory({ onOpened }: { onOpened: () => void }) {
  const { conversations, conversationsState, conversationsNote, conversationsLimit, sessionId, phase, loadConversations, openConversation, removeConversation, renameConversation, exportConversation } = useChat();
  const [q, setQ] = useState("");
  const [renaming, setRenaming] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const first = useRef(true);
  const [ready, setReady] = useState(false);       // the first load has finished: before that, "empty" would be a flash of wrong text
  // The first load is immediate; typing in the search box waits a moment so each key is not a request.
  useEffect(() => {
    const t = setTimeout(() => void loadConversations(q).then(() => setReady(true)), first.current ? 0 : 250);
    first.current = false;
    return () => clearTimeout(t);
  }, [q, loadConversations]);

  const download = async (id: string, name: string) => {
    const md = await exportConversation(id);
    if (md === null) return;
    const url = URL.createObjectURL(new Blob([md], { type: "text/markdown;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: fileName(name) });
    a.click();
    URL.revokeObjectURL(url);
  };
  const save = async (id: string) => {
    const t = title.trim();
    setRenaming(null);
    if (t) await renameConversation(id, t);
  };

  if (conversationsState === "off") {
    return <p className="p-4 text-sm text-fg-2">Saved conversations are switched off on this server (CHAT_PERSIST=0).</p>;
  }
  const nearLimit = !q.trim() && conversationsLimit !== null && conversations.length >= conversationsLimit - 10;
  return (
    <div data-lenis-prevent className="pane-scroll min-h-0 flex-1 overflow-y-auto p-4">
      <label className="relative mb-3 block">
        <span className="sr-only-text">Search saved conversations</span>
        <MagnifyingGlass size={14} aria-hidden className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-fg-3" />
        <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search titles and messages"
          className="h-9 w-full border border-line-strong bg-sheet pl-8 pr-3 text-[0.8125rem] text-fg placeholder:text-fg-3" />
      </label>
      {nearLimit && (
        <p role="status" className="mb-3 border border-line-strong bg-accent-wash px-3 py-2 text-[0.8125rem] text-fg">
          {conversations.length} of {conversationsLimit} saved chats. Past {conversationsLimit}, starting a new chat deletes the oldest one. Export or delete the ones you want to keep.
        </p>
      )}
      {conversationsNote && <p role="alert" className="mb-3 text-[0.8125rem] text-accent-text">{conversationsNote}</p>}
      {conversationsState === "loading" && conversations.length === 0 && <p className="text-[0.8125rem] text-fg-3">Loading...</p>}
      {ready && conversationsState !== "loading" && conversations.length === 0 && !conversationsNote && (
        <p className="max-w-[34ch] text-sm text-fg-2">{q.trim() ? "No saved chat matches that." : "No saved conversations yet. Every chat you have in this browser is kept here, and you can pick one up again after a restart."}</p>
      )}
      <ul className="space-y-2">
        {conversations.map((c) => (
          <li key={c.id} className={clsx("flex items-stretch gap-1 border", c.id === sessionId ? "border-fg" : "border-line")}>
            {renaming === c.id ? (
              <input autoFocus value={title} maxLength={80} aria-label="Chat title" onChange={(e) => setTitle(e.target.value)} onBlur={() => void save(c.id)}
                onKeyDown={(e) => { if (e.key === "Enter") void save(c.id); if (e.key === "Escape") setRenaming(null); }}
                className="min-w-0 flex-1 bg-sheet px-3 py-2.5 text-sm text-fg" />
            ) : (
              <button type="button" disabled={phase === "running"} onClick={async () => { await openConversation(c.id); onOpened(); }}
                className="min-w-0 flex-1 px-3 py-2.5 text-left hover:bg-paper-2 disabled:opacity-50">
                <span className="block truncate text-sm text-fg">{c.title}</span>
                <span className="text-[0.75rem] text-fg-3">{c.turns} message{c.turns === 1 ? "" : "s"} &middot; {when(c.updated)}</span>
              </button>
            )}
            <button type="button" aria-label={`Rename conversation: ${c.title}`} onClick={() => { setTitle(c.title); setRenaming(c.id); }}
              className="grid w-9 shrink-0 place-items-center text-fg-3 hover:bg-paper-2 hover:text-fg"><PencilSimple size={14} aria-hidden /></button>
            <button type="button" aria-label={`Export conversation as Markdown: ${c.title}`} onClick={() => void download(c.id, c.title)}
              className="grid w-9 shrink-0 place-items-center text-fg-3 hover:bg-paper-2 hover:text-fg"><DownloadSimple size={14} aria-hidden /></button>
            <button type="button" aria-label={`Delete conversation: ${c.title}`} onClick={() => void removeConversation(c.id)}
              className="grid w-9 shrink-0 place-items-center text-fg-3 hover:bg-paper-2 hover:text-accent-text">
              <Trash size={14} aria-hidden />
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
