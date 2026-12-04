# PassageProof | Team Lunafy

**Know what changed. Keep your evidence.** PassageProof helps workers check which employment document revision an issuer authorized and review evidence of changed terms. This is a fictional testnet prototype, not a legal or official identity service.

- [2:03 demo video](demo/PassageProof-demo.mp4) · [Watch on YouTube](https://youtu.be/JrgMq8KZJm4) · [English narration transcript](demo/PassageProof-en.txt) · [Judge presentation](docs/PassageProof-judge-deck.pdf)
- [Judge walkthrough](docs/COMPETITION.md)
- [Cardano Preprod lifecycle proof](evidence/p3.2/preprod-fictional-lifecycle-proof.json) · [Key rotation proof](evidence/p3.2/preprod-epoch1-rotation-proof.json) · [Suspension/resume proof](evidence/p3.2/preprod-suspend-resume-proof.json)
- [AI evaluation](evidence/p4/evaluation-r5.json) · [Viewer technical review](evidence/p5/README.md)

## Why use Cardano?

Cardano anchors a shared history of issuer-authorized revisions and revocations. A separate, local PDF comparison highlights cited changes, such as a fictional salary dropping from USD 1,200 to USD 900. PDFs and commitment openings stay local. A signature shows that a particular key authorized a document, not that the employer or contract is legitimate.

## Install and try it

Tested on macOS arm64 with Node 24.22.3 and npm 11.19.1. Install those versions, then run from the repository root:

    npm ci --ignore-scripts --no-fund
    npm run build
    npm run viewer:build
    npm run viewer:serve

Open http://127.0.0.1:4317 in Chromium or Microsoft Edge. Choose **Explore synthetic example** for the salary comparison. Choose **Check live pilot** for the separately labeled, fixed Phase 2 Preprod browser walkthrough.

To reproduce the fictional PDF commitment check without private pilot files, stop the server, generate the files in a new folder, and start the viewer again:

    node tools/viewer/make-synthetic-example.mjs judge-demo
    npm run viewer:serve

No worker account, wallet, Ollama, or private demo files are required. [See the expected results](docs/COMPETITION.md).

## Independent live testnet verification (no wallet or private files)

    node dist/src/cardano/public-pilot-cli.js --revision 2
    node dist/src/cardano/public-lifecycle-cli.js --revision 1
    node dist/src/cardano/public-lifecycle-cli.js --revision 2

The Phase 3 command verifies the pinned fictional registry and document history against fresh Koios observations. Both revisions are expected to be `REVOKED`, with historical signatures valid and `currentlyAuthorized: false`. `UNKNOWN` means evidence unavailable, stale or a chain-tip race after bounded read-only retries; try again later. Neither command matches a private PDF, sends a transaction, or confirms official identity. The hosted provider is a trust dependency.

## Tests

    npm test
    node --test tools/viewer/local.test.mjs
    node tools/analysis/test-pipeline.mjs
    npm run viewer:build

For Aiken 1.1.24, run aiken fmt --check and aiken check -D in contracts/cardano. Optional browser checks are in the [judge walkthrough](docs/COMPETITION.md).

Apache-2.0. Synthetic documents and testnet only. Midnight is not included in this release.
