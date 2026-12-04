import { type DemoScenario, runPhase3Demo } from "./phase3-demo.js";

const SCENARIOS: DemoScenario[] = [
  "valid",
  "superseded",
  "suspend",
  "rotate",
  "compromise",
  "revoke",
  "tampered-bundle",
  "missing-evidence",
  "multi-case",
];

const arg = process.argv[2] ?? "all";
if (arg === "all") {
  const results = Object.fromEntries(SCENARIOS.map(s => [s, runPhase3Demo(s)]));
  console.log(JSON.stringify(results, null, 2));
} else if (SCENARIOS.includes(arg as DemoScenario)) {
  console.log(JSON.stringify(runPhase3Demo(arg as DemoScenario), null, 2));
} else {
  console.error(`Unknown scenario: ${arg}. Supported: all, ${SCENARIOS.join(", ")}`);
  process.exitCode = 2;
}
