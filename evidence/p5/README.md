# Phase 5 browser baseline

Run from the repository root with the pinned Node/npm toolchain:

```sh
npm ci
npm run build
npm run viewer:build
npm run viewer:serve
```

Open http://127.0.0.1:4317 in a browser. The production Next.js static export is served only on loopback, with read-only GET/HEAD and CSP/referrer/no-store headers. Only two fixed public-only read routes (/api/public/pilot/1 and /api/public/pilot/2); no private upload or mutation endpoint. Stop the server with Ctrl+C. The synthetic example is illustrative, not a live AI run.

For automated Chromium acceptance, stop the viewer server first, then run `node tools/viewer/test.mjs`. Set PP_CHROMIUM to a compatible installed Chromium executable if the default local path is unavailable. This test uses only generated synthetic PDF/bundle/report data. Browser screenshots are ignored local artifacts.

## Recorded baseline checks

- Next.js 16.4.6 / React 19.3.1 static production build passed.
- Chromium 360px no horizontal overflow, skip-link keyboard focus, matching original PDF and modified PDF rejection, Ed25519 check against the supplied untrusted key, bundle revision shown with current status unknown.
- Real P4 deterministic report import, cited before/after salary excerpts, explicit consent before download, reset, zero external network requests/POSTs and empty local/session storage, IndexedDB and service worker registrations during the test.
- 241/241 Node tests passed; npm production audit reported 0 known advisories at check time.
- The browser checks a local selected revision header/signature and commitment against a supplied bundle; it does NOT independently authenticate complete lifecycle history, validate the issuer's identity, or establish current chain state. Imported reports are not independently re-extracted or authenticated. The local verifier is also exposed through the two fixed public read-only routes for the immutable P2 demo; P3 and arbitrary imported bundles remain unauthenticated by the browser. Browser export is a deliberate plaintext download, not a promise of owner-only OS permissions or automatic deletion.
- Remaining formal acceptance: complete P3 live lifecycle integration and independent teammate review, current issuer-wallet workflow compatibility/review, and consented human usability/adoption review. No outreach performed. P3/P4 acceptance remains open.

## Adoption hypothesis

Counselor or support desk helps a worker preserve and compare offer/contract documents. Worker verification is free without a wallet. Participating issuers pay their own anchor fees; organizational case-support funding is a hypothesis, not revenue. A shared ledger makes revision authorization independently inspectable but does not establish legal fairness or real job existence. Synthetic usability target: identify salary change and export evidence within three minutes, correctly distinguish signature from official approval. No participant evidence collected yet.


## Live integration and clean-checkout validation (30 November 2026)

- New public-only verifier returns CONFIRMED, not VALID (no PDF checked); independent P2 root, actual signed transaction history, current singleton and fresh tip checks are shared with the original CLI. Only pinned revision numbers 1/2 accepted; fixed loopback route, no private input, bounded requests, no cache, stale/outage/invalid input returns UNKNOWN. UI keeps local bundle checks distinct from live P2 public checks.
- Fresh live results: revision 1 superseded, revision 2 current, both independently confirmed. Browser proved the actual synthetic P2 revision 2 file against its live commitment using the private local opening, then rejected a changed byte and wrong-revision proof. Private PDF/opening stayed local; no signing, submission or real-worker data used.
- Real local Qwen report imported and displayed with before/after quotations and review question, with explicit export consent. Invalid cross-run citation rejected; second import resets export consent. Chromium mobile 360px, keyboard, no browser persistence or external browser requests. Provider outage, stale response, failed fetch and invalid public route tested.
- 242/242 Node regressions passed. Clean checkout from commit 33da7b4 in an isolated temporary directory: npm ci, npm run build, npm run viewer:build, node tools/viewer/test.mjs all passed; exit 0, temporary directory cleaned. Final extended browser test: PP_TEST_REAL_LOCAL_MODEL=1 PP_TEST_REAL_PRIVATE_PILOT=1 node tools/viewer/test.mjs, exit 0. Optional flags require local Ollama/model and existing owner-held synthetic pilot vault. Default test needs neither. Evidence logs: .toolchains/p5-clean.log, p5-live-regression.log, p5-complete-browser.log. Screenshots are private local build artifacts only.
- Explicit synthetic P2 proof export is available via node tools/viewer/export-pilot-disclosure.mjs 2 --private-export /absolute/owner-only-directory/proof.json (directory mode 0700; creates a new 0600 file outside repo, no overwrite). User must choose the destination deliberately. Opening discloses confidential verification material; never publish or upload. No actual private disclosure was exported during the automated integration test. No new payment signing or broadcast.
- Live verification relies on Koios hosted-provider evidence and local trusted viewer/server, not independent full-node consensus. The P2 registry is immutable; do not mistake it for the pending P3 registry. No new browser wallet extension or P3 issuer signing/submission was tested. The worker never needs a wallet. A named supported issuer signing workflow must still be documented/tested as applicable, not inferred from the read-only checks.
- Human acceptance remains pending: teammate labels/review, consented usability sessions and adoption evidence. See usability-review.md. Automated browser tests are not human usability research.

## Final technical acceptance (3 December 2026)

The owner waived human reviews for the competition MVP in favor of AI technical review and automated tests. This is not human usability or adoption evidence. Existing clean-install R3 rehearsal and dedicated local macOS Keychain issuer/governance signing workflow evidence were reviewed; no new signing or submission was necessary. The public viewer remains a fixed read-only P2 pilot, separate from P3 lifecycle evidence. Browser wallet extensions and Safari are not claimed. The worker does not need a wallet.

Main source now includes the baseline AbortController portability fix from R3, canonical metadata checks, extraction warnings and fail-closed incomplete report outcomes. Changed findings without both evidence sides are rejected; contradictory complete reports with warnings, uncertain terms or failed models are downgraded. Eight focused viewer tests, static production build, Chromium 159 and Edge 157 live current/superseded and outage checks with modern AbortSignal statics disabled passed. Fresh Chromium full workflow exercised actual synthetic P2 PDF/commitment, tamper rejection, real Qwen report, consented export, reset, keyboard/mobile, storage/network privacy and static symlink denial. Prior clean checkout rehearsal passed; final competition archive must be rebuilt and clean-tested in Phase 7 after these source updates.

Adoption remains hypothetical: no participant timings, external usability feedback, partnerships or revenue are claimed. Human validation remains future work, not a competition MVP gate. Plaintext exports require explicit consent and cannot be recalled by clearing the browser session.

## R6 evidence traceability fix

Preserves all nine allowlisted source span fields plus comparison identity, document identities/digests and parser/rule/prompt versions in consented export. Rejects missing or inconsistent provenance, duplicate findings and duplicate spans. Imported-report exports can be reopened with fresh consent; illustrative examples cannot masquerade as real reports. Browser does not independently authenticate the source excerpts.
