/** Why a document was retrieved, in words: the meaning match, and the keyword match when hybrid search found one. */
export function signalText(c: { similarity: number; retrieval?: { mode: string; bm25?: number; rank_cosine?: number | null; rank_bm25?: number | null; rerank?: number } | null }): string {
  const r = c.retrieval;
  if (!r) return "";
  const parts = [`meaning match ${c.similarity.toFixed(2)}${r.rank_cosine ? ` (rank ${r.rank_cosine})` : ""}`];
  if (r.mode === "hybrid") parts.push((r.bm25 ?? 0) > 0 ? `keyword match ${r.bm25!.toFixed(1)}${r.rank_bm25 ? ` (rank ${r.rank_bm25})` : ""}` : "no shared keywords");
  if (r.rerank !== undefined) parts.push(`rerank ${r.rerank.toFixed(2)}`);
  return parts.join(" · ");
}
