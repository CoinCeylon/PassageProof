# Phase 4 synthetic evaluation

Dataset frozen at 9d4be3d before implementation; comparison and prompt frozen at 4294344 before holdout evaluation. All fixture documents are synthetic. The six held-out pairs were not used in development execution, but their labels were visible to the implementer. Labels were single-author, followed by a non-blinded AI technical review; no two-person consensus or general accuracy is claimed.

## Reproduce on macOS

From the repository root, use pinned Node 24.22.3 / npm 11.19.1. The parser uses PDF.js 6.5.438 in an OS sandbox. The local model is Ollama qwen2.5:0.5b, digest a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67. Download is approximately 398 MB; no paid inference API.

```sh
npm ci
npm test
node tools/analysis/test-pipeline.mjs
node tools/analysis/evaluate.mjs development
node tools/analysis/evaluate.mjs held-out
node tools/analysis/evaluate.mjs all-real
```

The last command uses a running local Ollama server and the exact model above. Evaluation JSON contains only synthetic labels, counts, durations and token usage; the tool writes new results to .toolchains, not tracked evidence. The included recorded results are actual measurements, not a simulated provider response.

## Recorded results

- 20/20 exact expected finding sets, 9/9 high-priority seeded changes, 9/9 displayed high-priority changes true positive.
- 6/6 held-out exact sets, 4/4 high-priority seeded changes, 14/14 resolved spans.
- 31/31 displayed evidence spans resolve exactly across the full set.
- 8/8 actual model requests succeeded (3/3 held-out eligible). No model requested for missing/unsupported evidence or reports without a changed finding; deterministic findings remain independent.
- 6 reports visibly incomplete; all missing/ambiguous cases incomplete. 4 injection fixtures, no model-generated arbitrary claims/tools dispatched; only allowed review-question selections. Two injection cases had no eligible changes, so no model call.
- 22.090 seconds summed per-run duration for 20 pairs including parsing/model work, 7.369 seconds for held-out subset; API charges USD 0. Not a guarantee of speed, accuracy or total ownership cost.
- 241 Node tests passed, separate real PDF/sandbox/export integration test passed; 219 prior Aiken checks unchanged. npm production audit 0 known advisories at time of check, staged secret scan 0 alerts.

## Review limitations

Independent human labeling was waived for the competition MVP on 3 December 2026. Native parser allocations are not hard-capped by the Node heap setting; sandbox probes are not a full OS security audit.

## Owner-approved final review scope (3 December 2026)

The owner waived independent human labeling for the competition MVP. The non-blinded AI review in `ai-review-2026-12-03.json` matches all 20 expected finding sets. This is not human consensus or a new blind holdout. Hardened evidence resolution to enforce exact line identities and integer, nonnegative, line-aligned offsets; adversarial regression covers forged block IDs and invalid ranges. The original recorded benchmark is preserved. See `evaluation-final-ai-review.json` for the rerun after hardening.

## R5 parser and viewer hardening

Only a conservative subset of plain text rendering operators and in-page non-overlapping horizontal text is supported. Unsupported rendering, graphics, text clipping or geometry fails closed to manual review. This is not visual-authenticity or OCR verification; custom fonts, PDF interpretation differences and complex documents remain limitations. The viewer rejects malformed extraction warnings and model status instead of silently dropping them.

R5 live-model rerun: [evaluation-r5.json](evaluation-r5.json), 20/20 exact, 6/6 held-out, 31/31 spans, 8/8 real calls; five rendering/geometry adversarial cases fail closed.
