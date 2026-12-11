import { describe, expect, it } from "vitest";
import { signalText } from "./retrieval-signal";

describe("signalText", () => {
  it("is empty without retrieval info", () => { expect(signalText({ similarity: 0.5 })).toBe(""); expect(signalText({ similarity: 0.5, retrieval: null })).toBe(""); });
  it("cosine mode names only the meaning match", () => {
    expect(signalText({ similarity: 0.62, retrieval: { mode: "cosine", rank_cosine: 1 } })).toBe("meaning match 0.62 (rank 1)");
  });
  it("hybrid mode adds the keyword match, or says there was none", () => {
    expect(signalText({ similarity: 0.5, retrieval: { mode: "hybrid", bm25: 2.46, rank_cosine: 2, rank_bm25: 1 } })).toBe("meaning match 0.50 (rank 2) · keyword match 2.5 (rank 1)");
    expect(signalText({ similarity: 0.5, retrieval: { mode: "hybrid", bm25: 0, rank_cosine: 1, rank_bm25: null } })).toBe("meaning match 0.50 (rank 1) · no shared keywords");
  });
  it("mentions the rerank score when there is one", () => {
    expect(signalText({ similarity: 0.5, retrieval: { mode: "hybrid", bm25: 1, rerank: 0.876 } })).toContain("rerank 0.88");
  });
});
