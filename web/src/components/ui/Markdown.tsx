"use client";
import { memo, useState, type ReactNode } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { Check, Copy } from "@phosphor-icons/react";

type HNode = { type?: string; value?: string; children?: HNode[]; properties?: { className?: string[] } };
const hastText = (n?: HNode): string => (!n ? "" : n.type === "text" ? n.value ?? "" : (n.children ?? []).map(hastText).join(""));

function CodeBlock({ text, lang, children }: { text: string; lang: string | null; children: ReactNode }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text.replace(/\n$/, "")); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard blocked: nothing to do */ }
  };
  return (
    <div className="my-2 overflow-hidden border border-rule bg-code text-code-fg">
      <div className="flex items-center justify-between border-b border-code-fg/20 px-3 py-1 text-[0.75rem] text-code-fg/70">
        <span>{lang ?? "code"}</span>
        <button type="button" onClick={copy} className="flex items-center gap-1 hover:text-code-fg" aria-label="Copy code">
          {copied ? <Check size={11} aria-hidden /> : <Copy size={11} aria-hidden />}{copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 text-[0.8125rem] leading-relaxed text-code-fg [&_code]:border-0 [&_code]:bg-transparent [&_code]:p-0">{children}</pre>
    </div>
  );
}

const components: Components = {
  pre: ({ node, children }) => {
    const code = (node as HNode | undefined)?.children?.[0];
    const cls = code?.properties?.className?.find((c) => c.startsWith("language-"));
    return <CodeBlock text={hastText(code)} lang={cls ? cls.slice(9) : null}>{children}</CodeBlock>;
  },
  code: ({ className, children }) => <code className={`border border-line bg-paper-2 px-1 py-0.5 text-[0.85em] ${className ?? ""}`}>{children}</code>,
  a: ({ href, children }) => <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="text-fg underline underline-offset-4 hover:text-fg-2">{children}</a>,
  // Images are never fetched: an <img> whose URL carries data from the conversation is a classic way to leak it.
  img: ({ alt }) => <span className="text-fg-3">[image not loaded{alt ? `: ${alt}` : ""}]</span>,
  table: ({ children }) => <div className="my-2 overflow-x-auto"><table className="w-full border-collapse text-left text-[0.8rem]">{children}</table></div>,
  th: ({ children }) => <th className="border border-line bg-paper-3 px-2 py-1 font-medium">{children}</th>,
  td: ({ children }) => <td className="border border-line px-2 py-1">{children}</td>,
};

const BODY = "break-words [&>*:first-child]:mt-0 [&>*:last-child]:mb-0 [&_p]:my-2 [&_ul]:my-2 [&_ul]:list-disc [&_ul]:pl-5 [&_ol]:my-2 [&_ol]:list-decimal [&_ol]:pl-5 [&_li]:my-0.5 [&_h1]:mb-1 [&_h1]:mt-3 [&_h1]:text-base [&_h1]:font-semibold [&_h2]:mb-1 [&_h2]:mt-3 [&_h2]:text-[0.95rem] [&_h2]:font-semibold [&_h3]:mb-1 [&_h3]:mt-2 [&_h3]:font-semibold [&_blockquote]:my-2 [&_blockquote]:border-l-2 [&_blockquote]:border-line-strong [&_blockquote]:pl-3 [&_blockquote]:text-fg-2 [&_hr]:my-3 [&_hr]:border-line [&_strong]:font-semibold";

/** Model output as markdown. Raw HTML in the text is not interpreted (react-markdown escapes it), link schemes are
 *  filtered by its default URL transform, and images are replaced by a note. */
export const Markdown = memo(function Markdown({ text }: { text: string }) {
  return <div className={BODY}><ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>{text}</ReactMarkdown></div>;
});
