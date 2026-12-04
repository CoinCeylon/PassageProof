# Judge walkthrough | PassageProof

1. In **Review comparison**, use **Explore synthetic example**. Find the quoted USD 1,200 and USD 900 terms. The example is fictional and advisory.
2. Generate the offline files as in the README. Open the fictional contract and its bundle under **Verify document**. Expect **Matches supplied commitment** and **current status unknown**. A bundle alone does not establish issuer or chain authorization.
3. Under **Public revision history**, pick revision 2 or 1 and click **Check live pilot**. The fixed Phase 2 pilot should show current or superseded. If public data is unavailable or stale, the viewer shows **Unknown**.
4. The public-field proof files in the README separately document Phase 3 issue → revise → revoke and key rotation. Both historical signatures verified after revocation. Run the pinned-root read-only lifecycle commands in the README for fresh verification; a changing or unavailable tip fails closed. The fixed Phase 2 browser view does not claim to verify this separate registry.

## Scope and compatibility

- The worker view passed tests in clean Chromium and Microsoft Edge profiles with no wallet extension. Safari and issuer wallet-extension integration are not claimed. Private document bytes are not sent to the hosted provider through the viewer.
- The issuer and governance workflow used dedicated Cardano Preprod keys with a local macOS Keychain signer, detached payment signatures, and guarded submissions. This release does not distribute private credentials, real documents, or a production wallet integration.
- Testnet state is read via a hosted provider, not an independently synchronized full node. The updated video and slide 5 include confirmed suspension and resume. Live compromise marking is not claimed.
- After building, stop the viewer before running node tools/viewer/review-smoke.mjs judge-demo. PP_CHROMIUM may select a browser executable. Run node tools/viewer/public-portability.mjs for live checks; PP_EDGE may point to an Edge executable.
- AI evaluation used 20 synthetic pairs, including six held out from development execution. These are fixture results, not real-world accuracy. An owner-approved non-blinded AI technical review replaced independent human labeling and usability review for the competition MVP; neither human consensus nor adoption is claimed.

## Adoption to test

A counselor or NGO support desk is a plausible first user. Workers would verify for free; participating issuers could cover anchoring. These are hypotheses, not confirmed users, partnerships, or revenue. A consented synthetic usability session can measure whether reviewers find the salary change and explain what a signature proves.

The parser accepts only a narrow plain-text rendering subset; invisible, off-page, overlapping, clipping and non-default rendering fixtures now trigger manual review. Extracted text is not visual-authenticity evidence. Equal comparable agreed/received fee amounts are not flagged solely for a label change. No whole-contract review is claimed.

### Evidence export

The viewer checks the structure and internal consistency of imported evidence, including page/block IDs, extraction IDs, offsets, hashes and unique findings. A consented export retains source references and comparison/version metadata; imported-report exports can be reopened, with fresh consent required for each export. Source authenticity is not established by these structural checks: the original PDF and extraction are still needed to check the quotations. Exported excerpts and digests are private. Illustrative demo exports are not accepted as genuine comparison reports.
