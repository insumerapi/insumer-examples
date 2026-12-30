// Verifies the twenty extra cases in this directory with the insumer-verify pinned one level up.
//
//   cd vectors && npm ci
//   node cases/run.mjs
//
// It makes no network request: keys come from ../jwks-2026-09-18.json, checked by digest.
// Each case states the verifier's time in `verifierTime`. insumer-verify reads the system clock
// and has no option for it, so this runner sets the clock the verifier sees, for one case at a time.
//
// Exit 0 = all twenty cases are present and each produced exactly the expected result.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { verifyAttestation } from "insumer-verify";

const CASE_COUNT = 20;
const JWKS_SHA256 = "506d8ee2b056c65d4267237209b1802e3376bd5e3b08e988158bdacb9fc7a244";
const here = dirname(fileURLToPath(import.meta.url));

const bytes = readFileSync(join(here, "..", "jwks-2026-09-18.json"));
if (createHash("sha256").update(bytes).digest("hex") !== JWKS_SHA256) {
  console.error("jwks-2026-09-18.json: digest differs");
  process.exit(2);
}
const jwks = JSON.parse(bytes.toString("utf8"));
globalThis.fetch = async (url) => {
  throw new Error(`network request: ${url}`);
};

const RealDate = Date;
async function at(time, fn) {
  const t = RealDate.parse(time);
  if (Number.isNaN(t)) throw new Error(`verifierTime is not a date: ${time}`);
  globalThis.Date = class extends RealDate {
    constructor(...args) {
      if (args.length) super(...args);
      else super(t);
    }
    static now() {
      return t;
    }
  };
  try {
    return await fn();
  } finally {
    globalThis.Date = RealDate;
  }
}

const files = readdirSync(here).filter((f) => /^m\d\d-.*\.json$/.test(f)).sort();
let failed = 0;
for (const [i, f] of files.entries()) {
  const c = JSON.parse(readFileSync(join(here, f), "utf8"));
  const problems = [];
  if (`${c.vector}.json` !== f) problems.push(`file name and case name differ: ${f}, ${c.vector}`);
  if (Number(f.slice(1, 3)) !== i + 1) problems.push(`expected case ${i + 1} here`);
  try {
    const r = await at(c.verifierTime, () => verifyAttestation(c.response, { ...c.options, jwks }));
    if (r.valid !== c.expected.valid) problems.push(`valid: expected ${c.expected.valid}, got ${r.valid}`);
    for (const [name, want] of Object.entries(c.expected.checks)) {
      const got = r.checks[name]?.passed;
      if (got !== want) problems.push(`${name}: expected ${want}, got ${got}`);
    }
    if (r.checks.pq?.status !== c.expected.pq.status)
      problems.push(`pq.status: expected ${c.expected.pq.status}, got ${r.checks.pq?.status}`);
  } catch (e) {
    problems.push(`threw: ${e.message}`);
  }
  if (problems.length) failed++;
  console.log(`${problems.length ? "FAIL" : "ok  "}  ${f.slice(0, -5)}`);
  for (const p of problems) console.log(`        ${p}`);
}
console.log("");
console.log(`${files.length - failed}/${files.length} cases matched their expectation.`);
if (files.length !== CASE_COUNT) console.log(`Expected ${CASE_COUNT} cases in this directory, found ${files.length}.`);
process.exit(failed || files.length !== CASE_COUNT ? 1 : 0);
