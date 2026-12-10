// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { sha256, toBase64Url, toHex, utf8 } from "@emojery/shared/core";
import { canonicalJwk, commitMessage, recordRun, snapshotJwks } from "../src/mirror.js";
import { Report } from "../src/report.js";
import { Publisher } from "./helpers/publisher.js";

const leaf = (i) => utf8(`leaf ${i}`);

async function withDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), "mirror-"));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const run = (dir, pub, verdict = "PASS") => {
  const report = new Report();
  if (verdict === "FAIL") report.fail("something");
  return recordRun({ dir, bucket: pub.host("bucket"), logName: pub.logName, keyAt: () => pub.key.pk, report, state: { origin: pub.origin, size: pub.leaves.length }, jwksAdded: [], now: new Date("2026-10-24T06:00:00Z") });
};

test("copies new anchors along prev, once, and moves latest.json", async () => {
  await withDir(async (dir) => {
    const pub = new Publisher();
    await pub.seal([leaf(0), leaf(1)]);
    await pub.publish();
    await pub.anchor(1_790_000_000);
    await pub.seal([leaf(2)]);
    await pub.publish();
    await pub.anchor(1_790_001_800);

    const first = await run(dir, pub);
    assert.equal(first.anchors, 2);
    assert.equal(first.message, "🌱 Log started: first timestamp in Rekor at 3 entries");
    assert.deepEqual((await readdir(join(dir, "g0/anchors"))).sort(), ["2.json", "3.json", "latest.json"]);
    assert.equal(await readFile(join(dir, "g0/anchors/latest.json"), "utf8"), await readFile(join(dir, "g0/anchors/3.json"), "utf8"));

    const again = await run(dir, pub);
    assert.equal(again.anchors, 0);
    assert.equal(again.message, "✅ Verified 3 entries");
    await pub.seal([leaf(3)]);
    await pub.publish();
    await pub.anchor(1_790_003_600);
    assert.equal((await run(dir, pub)).message, "⚓ Timestamped the log at 4 entries in Rekor");
    const lines = (await readFile(join(dir, "verdicts/2026-10.ndjson"), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.deepEqual(Object.keys(lines[0]), ["at", "verdict", "origin", "size", "notes", "jwksAdded"]);
  });
});

test("a lag the run closed by copying the anchors stays out of its verdict line, so the next run repeats it", async () => {
  await withDir(async (dir) => {
    const pub = new Publisher();
    await pub.seal([leaf(0)]);
    await pub.publish();
    await pub.anchor(1_790_000_000);
    await run(dir, pub);
    await pub.seal([leaf(1)]);
    await pub.publish();
    await pub.anchor(1_790_001_800);

    const record = async (lagged) => {
      const report = new Report();
      if (lagged) report.lag("the mirror lags: its newest anchor is 1, the bucket's is 2");
      report.warn("an unrelated note");
      await recordRun({ dir, bucket: pub.host("bucket"), logName: pub.logName, keyAt: () => pub.key.pk, report, state: { origin: pub.origin, size: 2 }, jwksAdded: [], now: new Date("2026-10-24T06:00:00Z") });
    };
    await record(true);
    await record(false);
    const lines = (await readFile(join(dir, "verdicts/2026-10.ndjson"), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(lines.at(-2).notes, ["an unrelated note"]);
    assert.deepEqual(lines.at(-1), lines.at(-2));
  });
});

test("a lag the run did not close stays in its verdict line", async () => {
  await withDir(async (dir) => {
    const pub = new Publisher();
    await pub.seal([leaf(0)]);
    await pub.publish();
    await pub.anchor(1_790_000_000);
    await run(dir, pub);
    const report = new Report();
    report.lag("the mirror lags: its newest anchor is 0, the bucket's is 1");
    await recordRun({ dir, bucket: pub.host("bucket"), logName: pub.logName, keyAt: () => pub.key.pk, report, state: { origin: pub.origin, size: 1 }, jwksAdded: [], now: new Date("2026-10-24T06:00:00Z") });
    const lines = (await readFile(join(dir, "verdicts/2026-10.ndjson"), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(lines.at(-1).notes, ["the mirror lags: its newest anchor is 0, the bucket's is 1"]);
  });
});

test("keeps a differing anchor beside the mirror's copy and fails the run", async () => {
  await withDir(async (dir) => {
    const pub = new Publisher();
    await pub.seal([leaf(0)]);
    await pub.publish();
    await pub.anchor(1_790_000_000);
    await run(dir, pub);
    const held = await readFile(join(dir, "g0/anchors/1.json"), "utf8");

    // The bucket now serves another anchor at the same size.
    await pub.anchor(1_790_000_100);
    const report = new Report();
    await recordRun({ dir, bucket: pub.host("bucket"), logName: pub.logName, keyAt: () => pub.key.pk, report, state: { origin: pub.origin, size: 1 }, jwksAdded: [], now: new Date() });
    assert.equal(report.verdict, "FAIL");
    assert.equal(await readFile(join(dir, "g0/anchors/1.json"), "utf8"), held);
    assert.equal(await readFile(join(dir, "g0/anchors/latest.json"), "utf8"), held);
    const files = await readdir(join(dir, "g0/anchors"));
    assert.equal(files.filter((f) => f.startsWith("1.conflict-")).length, 1);
  });
});

test("copies index.json only on PASS and mirrors every generation's anchors", async () => {
  await withDir(async (dir) => {
    const pub = new Publisher();
    await pub.seal([leaf(0), leaf(1)]);
    await pub.publish();
    await pub.anchor(1_790_000_000);
    await pub.rewind(1, "test");
    await pub.seal([leaf(9)]);
    await pub.publish();
    await pub.anchor(1_790_003_600);

    await run(dir, pub, "FAIL");
    await assert.rejects(readFile(join(dir, "index.json")));
    assert.ok(await readFile(join(dir, "g0/anchors/2.json")));
    assert.ok(await readFile(join(dir, "g1/anchors/2.json")));
    await run(dir, pub, "PASS");
    assert.ok(await readFile(join(dir, "index.json")));
  });
});

test("snapshots the providers' new RSA keys and reports what it added", async () => {
  await withDir(async (dir) => {
    const n = toBase64Url(new Uint8Array([1, 2, 3, 4]));
    const keys = { keys: [{ kty: "RSA", n, e: "AQAB", kid: "a" }, { kty: "EC", x: "x" }] };
    const providers = [{ id: "test", iss: "https://issuer.test", aud: [], jwksUri: "https://issuer.test/jwks" }];
    const added = await snapshotJwks(dir, providers, async () => keys, () => {});
    const name = toHex(await sha256(new Uint8Array([1, 2, 3, 4])));
    const bytes = await readFile(join(dir, `jwks/test/${name}.json`), "utf8");
    assert.equal(bytes, canonicalJwk({ n, e: "AQAB" }));
    assert.deepEqual(added, [toHex(await sha256(utf8(bytes)))]);
    assert.deepEqual(await snapshotJwks(dir, providers, async () => keys, () => {}), []);
    const notes = [];
    await snapshotJwks(dir, providers, async () => {
      throw new Error("down");
    }, (s) => notes.push(s));
    assert.deepEqual(notes, ["jwks of test: down"]);
  });
});

test("names the run's main event in plain words, with a body only for what the first line leaves out", () => {
  const base = { verdict: "PASS", origin: "log.emojery.app/g0", size: 64, full: false, anchor: null, anchors: 0, conflicts: 0, opened: null, jwks: 0, index: false };
  const msg = (r) => commitMessage({ ...base, ...r });
  const g0 = (size) => ({ origin: "log.emojery.app/g0", size });
  assert.equal(msg({}), "✅ Verified 64 entries");
  assert.equal(msg({ size: 1 }), "✅ Verified 1 entry");
  assert.equal(msg({ full: true }), "🔍 Nightly full check: all 64 entries replayed and verified");
  assert.equal(msg({ verdict: "WAIT" }), "⏳ Check waiting at 64 entries: the newest part is not timestamped or not reachable yet");
  assert.equal(msg({ anchor: g0(65), anchors: 1 }), "⚓ Timestamped the log at 65 entries in Rekor");
  assert.equal(msg({ anchor: g0(65), anchors: 1, full: true }), "⚓ Timestamped the log at 65 entries in Rekor\n\nNightly full check: every entry was replayed from the start.");
  assert.equal(msg({ verdict: "WAIT", anchor: { origin: "log-staging.emojery.app/g6", size: 157 }, anchors: 3 }), "⏳ Timestamped the log at 157 entries (generation 6) in Rekor (3 anchors) (check waiting)");
  assert.equal(msg({ jwks: 2, verdict: "WAIT" }), "🔐 Saved 2 new sign-in provider keys (check waiting)");
  assert.equal(msg({ index: true, jwks: 1 }), "🔐 Saved 1 new sign-in provider key\n\nAlso updated index.json.");
  assert.equal(msg({ index: true }), "🧭 Updated the record of log restarts (index.json)");
  assert.equal(msg({ opened: "log.emojery.app/g1", anchor: { origin: "log.emojery.app/g1", size: 1 }, anchors: 1 }), "🧹 Log restarted as generation 1");
  assert.equal(msg({ opened: "log.emojery.app/g0", anchor: g0(3), anchors: 2 }), "🌱 Log started: first timestamp in Rekor at 3 entries");
  assert.equal(msg({ verdict: "FAIL", anchor: g0(65), anchors: 1 }), "❌ Check failed at 64 entries: the log is inconsistent, see the notes in verdicts/\n\nAlso timestamped 1 anchor in Rekor.");
  assert.equal(msg({ verdict: "FAIL", conflicts: 2 }), "❌ Anchor conflict at 64 entries: the log served a different anchor than the one recorded here\n\n2 anchors conflict.");
  assert.equal(msg({ origin: null, size: null, verdict: "FAIL" }), "❌ Check failed at an unknown number of entries: the log is inconsistent, see the notes in verdicts/");
  assert.equal(msg({ origin: "log.emojery.app/g2", size: 3 }), "✅ Verified 3 entries (generation 2)");
});
