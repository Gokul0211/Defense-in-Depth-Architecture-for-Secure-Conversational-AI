"use client";
import { Children, memo, useState, type ReactNode } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { Check, Copy, DownloadSimple } from "@phosphor-icons/react";

type HNode = { type?: string; value?: string; children?: HNode[]; properties?: { className?: string[] } };
const hastText = (n?: HNode): string => (!n ? "" : n.type === "text" ? n.value ?? "" : (n.children ?? []).map(hastText).join(""));

const EXT: Record<string, string> = {
  html: "html", htm: "html", css: "css", js: "js", javascript: "js", jsx: "jsx", ts: "ts", typescript: "ts", tsx: "tsx",
  json: "json", py: "py", python: "py", sh: "sh", bash: "sh", shell: "sh", powershell: "ps1", sql: "sql", yaml: "yml", yml: "yml",
  xml: "xml", svg: "svg", md: "md", markdown: "md", csv: "csv", java: "java", c: "c", cpp: "cpp", go: "go", rust: "rs", rs: "rs",
};
/** The name a code block is saved under: index.html for a page, code.<ext> otherwise (.txt for a language we do not know). */
export const downloadName = (lang: string | null) => {
  const ext = EXT[(lang ?? "").toLowerCase()] ?? "txt";
  return ext === "html" ? "index.html" : `code.${ext}`;
};

function CodeBlock({ text, lang, children }: { text: string; lang: string | null; children: ReactNode }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text.replace(/\n$/, "")); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard blocked: nothing to do */ }
  };
  // Saved as plain text, never opened: the browser stores the file, nothing in it runs here.
  const download = () => {
    const url = URL.createObjectURL(new Blob([text.replace(/\n$/, "")], { type: "text/plain;charset=utf-8" }));
    Object.assign(document.createElement("a"), { href: url, download: downloadName(lang) }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <div className="my-2 overflow-hidden border border-rule bg-code text-code-fg">
      <div className="flex items-center justify-between gap-3 border-b border-code-fg/20 px-3 py-1 text-[0.75rem] text-code-fg/70">
        <span className="mr-auto">{lang ?? "code"}</span>
        <button type="button" onClick={download} className="flex items-center gap-1 hover:text-code-fg" aria-label={`Download as ${downloadName(lang)}`}>
          <DownloadSimple size={11} aria-hidden />Download
        </button>
        <button type="button" onClick={copy} className="flex items-center gap-1 hover:text-code-fg" aria-label="Copy code">
          {copied ? <Check size={11} aria-hidden /> : <Copy size={11} aria-hidden />}{copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 text-[0.8125rem] leading-relaxed text-code-fg [&_code]:border-0 [&_code]:bg-transparent [&_code]:p-0">{children}</pre>
    </div>
  );
}

// Models write <br> inside table cells and lists to break a line. Raw HTML stays escaped, so <br> outside code is turned
// into a line-separator character here and drawn as a real line break by the text-bearing components below.
const LB = "\u2028";
const withBreaks = (children: ReactNode): ReactNode =>
  Children.map(children, (c) => (typeof c === "string" && c.includes(LB) ? c.split(LB).flatMap((part, i) => (i ? [<br key={i} />, part] : [part])) : c));
const brToToken = (md: string) => md.split(/(```[\s\S]*?```|~~~[\s\S]*?~~~)/).map((seg, i) => (i % 2 ? seg : seg.replace(/<br\s*\/?>/gi, LB))).join("");

const components: Components = {
  pre: ({ node, children }) => {
    const code = (node as HNode | undefined)?.children?.[0];
    const cls = code?.properties?.className?.find((c) => c.startsWith("language-"));
    return <CodeBlock text={hastText(code)} lang={cls ? cls.slice(9) : null}>{children}</CodeBlock>;
  },
  code: ({ className, children }) => <code className={`border border-line bg-paper-2 px-1 py-0.5 text-[0.85em] ${className ?? ""}`}>{typeof children === "string" ? children.replaceAll(LB, "<br>") : children}</code>,
  p: ({ children }) => <p>{withBreaks(children)}</p>,
  li: ({ children }) => <li>{withBreaks(children)}</li>,
  a: ({ href, children }) => <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="text-fg underline underline-offset-4 hover:text-fg-2">{children}</a>,
  // Images are never fetched: an <img> whose URL carries data from the conversation is a classic way to leak it.
  img: ({ alt }) => <span className="text-fg-3">[image not loaded{alt ? `: ${alt}` : ""}]</span>,
  table: ({ children }) => <div className="my-2 overflow-x-auto"><table className="w-full border-collapse text-left text-[0.8rem]">{children}</table></div>,
  th: ({ children }) => <th className="border border-line bg-paper-3 px-2 py-1 font-medium">{withBreaks(children)}</th>,
  td: ({ children }) => <td className="border border-line px-2 py-1">{withBreaks(children)}</td>,
};

const BODY = "break-words [&>*:first-child]:mt-0 [&>*:last-child]:mb-0 [&_p]:my-2 [&_ul]:my-2 [&_ul]:list-disc [&_ul]:pl-5 [&_ol]:my-2 [&_ol]:list-decimal [&_ol]:pl-5 [&_li]:my-0.5 [&_h1]:mb-1 [&_h1]:mt-3 [&_h1]:text-base [&_h1]:font-semibold [&_h2]:mb-1 [&_h2]:mt-3 [&_h2]:text-[0.95rem] [&_h2]:font-semibold [&_h3]:mb-1 [&_h3]:mt-2 [&_h3]:font-semibold [&_blockquote]:my-2 [&_blockquote]:border-l-2 [&_blockquote]:border-line-strong [&_blockquote]:pl-3 [&_blockquote]:text-fg-2 [&_hr]:my-3 [&_hr]:border-line [&_strong]:font-semibold";

/** Model output as markdown. Raw HTML in the text is not interpreted (react-markdown escapes it), link schemes are
 *  filtered by its default URL transform, and images are replaced by a note. */
export const Markdown = memo(function Markdown({ text }: { text: string }) {
  return <div className={BODY}><ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>{brToToken(text)}</ReactMarkdown></div>;
});
