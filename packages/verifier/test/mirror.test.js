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
    assert.equal(first.message, `🧹 new generation ${pub.logName}/g0\n\nverdict: pass at ${pub.origin} 3\nanchors: 2 new`);
    assert.deepEqual((await readdir(join(dir, "g0/anchors"))).sort(), ["2.json", "3.json", "latest.json"]);
    assert.equal(await readFile(join(dir, "g0/anchors/latest.json"), "utf8"), await readFile(join(dir, "g0/anchors/3.json"), "utf8"));

    const again = await run(dir, pub);
    assert.equal(again.anchors, 0);
    assert.equal(again.message.split("\n")[0], `✅ pass ${pub.origin} 3`);
    await pub.seal([leaf(3)]);
    await pub.publish();
    await pub.anchor(1_790_003_600);
    assert.equal((await run(dir, pub)).message.split("\n")[0], `⚓ anchor ${pub.logName}/g0 4`);
    const lines = (await readFile(join(dir, "verdicts/2026-10.ndjson"), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.deepEqual(Object.keys(lines[0]), ["at", "verdict", "origin", "size", "notes", "jwksAdded"]);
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

test("leads the commit message with the run's main event, in lowercase", () => {
  const base = { verdict: "PASS", origin: "log.emojery.app/g0", size: 64, full: false, anchor: null, anchors: 0, conflicts: 0, opened: null, jwks: 0, index: false };
  const head = (r) => commitMessage({ ...base, ...r }).split("\n")[0];
  assert.equal(head({}), "✅ pass log.emojery.app/g0 64");
  assert.equal(head({ verdict: "WAIT" }), "⏳ wait log.emojery.app/g0 64");
  assert.equal(head({ full: true }), "✅ full pass log.emojery.app/g0 64");
  assert.equal(head({ anchor: { origin: "log.emojery.app/g0", size: 65 }, anchors: 1 }), "⚓ anchor log.emojery.app/g0 65");
  assert.equal(head({ verdict: "WAIT", anchor: { origin: "log.emojery.app/g0", size: 65 }, anchors: 1 }), "⏳ anchor log.emojery.app/g0 65");
  assert.equal(head({ jwks: 2, verdict: "WAIT" }), "🔐 add 2 jwks keys (wait)");
  assert.equal(head({ index: true, jwks: 1 }), "🔐 add 1 jwks key");
  assert.equal(head({ index: true }), "🧭 update index");
  assert.equal(head({ opened: "log.emojery.app/g1", anchor: { origin: "log.emojery.app/g1", size: 1 } }), "🧹 new generation log.emojery.app/g1");
  assert.equal(head({ verdict: "FAIL", anchor: { origin: "log.emojery.app/g0", size: 65 } }), "❌ fail log.emojery.app/g0 64");
  assert.equal(head({ verdict: "FAIL", conflicts: 1 }), "❌ anchor conflict log.emojery.app/g0 64");
  assert.equal(head({ origin: null, size: null, verdict: "FAIL" }), "❌ fail - -");
  assert.equal(commitMessage({ ...base, jwks: 1, full: true }), "🔐 add 1 jwks key\n\nverdict: pass at log.emojery.app/g0 64, full replay\njwks: 1 new");
});
