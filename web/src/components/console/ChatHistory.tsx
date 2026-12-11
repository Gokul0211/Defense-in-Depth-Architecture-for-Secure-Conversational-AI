"use client";
import { useEffect } from "react";
import { Trash } from "@phosphor-icons/react";
import clsx from "clsx";
import { useChat } from "@/lib/state/chat-store";

const when = (t: number) => {
  const d = new Date(t * 1000), now = new Date();
  return d.toDateString() === now.toDateString() ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleDateString([], { month: "short", day: "numeric" });
};

/** Saved conversations of this browser. They live on the server, signed, so a restart does not lose them. */
export function ChatHistory({ onOpened }: { onOpened: () => void }) {
  const { conversations, conversationsState, conversationsNote, sessionId, phase, loadConversations, openConversation, removeConversation } = useChat();
  useEffect(() => { void loadConversations(); }, [loadConversations]);

  if (conversationsState === "off") {
    return <p className="p-4 text-sm text-fg-2">Saved conversations are switched off on this server (CHAT_PERSIST=0).</p>;
  }
  return (
    <div data-lenis-prevent className="pane-scroll min-h-0 flex-1 overflow-y-auto p-4">
      {conversationsNote && <p role="alert" className="mb-3 text-[0.8125rem] text-accent-text">{conversationsNote}</p>}
      {conversationsState === "loading" && conversations.length === 0 && <p className="text-[0.8125rem] text-fg-3">Loading...</p>}
      {conversationsState !== "loading" && conversations.length === 0 && !conversationsNote && (
        <p className="max-w-[34ch] text-sm text-fg-2">No saved conversations yet. Every chat you have in this browser is kept here, and you can pick one up again after a restart.</p>
      )}
      <ul className="space-y-2">
        {conversations.map((c) => (
          <li key={c.id} className={clsx("flex items-stretch gap-1 border", c.id === sessionId ? "border-fg" : "border-line")}>
            <button type="button" disabled={phase === "running"} onClick={async () => { await openConversation(c.id); onOpened(); }}
              className="min-w-0 flex-1 px-3 py-2.5 text-left hover:bg-paper-2 disabled:opacity-50">
              <span className="block truncate text-sm text-fg">{c.title}</span>
              <span className="text-[0.75rem] text-fg-3">{c.turns} message{c.turns === 1 ? "" : "s"} &middot; {when(c.updated)}</span>
            </button>
            <button type="button" aria-label={`Delete conversation: ${c.title}`} onClick={() => void removeConversation(c.id)}
              className="grid w-10 shrink-0 place-items-center text-fg-3 hover:bg-paper-2 hover:text-accent-text">
              <Trash size={14} aria-hidden />
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
