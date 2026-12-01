// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeLeaf, OP, utf8 } from "@emojery/shared/core";
import { fastCheck } from "../src/fast.js";
import { Report } from "../src/report.js";
import { Publisher } from "./helpers/publisher.js";

const NOW = 1792800000;
// Opaque leaves are enough here: the fast run decodes only the leaves in the new range,
// and these tests keep that range empty or ENROLL-free by pinning first.
const junk = (n, from = 0) => Array.from({ length: n }, (_, i) => encodeLeaf({ op: OP.REVOKE, enrollSeq: BigInt(from + i), reasonCode: 'automation', caseId: new Uint8Array(16), banUntil: 0 }));

async function run(p, pinned, now = NOW) {
  const report = new Report();
  const ctx = { logName: p.logName, pins: p.pins, bucket: p.host("bucket"), mirror: p.host("mirror"), report, now, shards: [p.shard.pin] };
  const state = await fastCheck(ctx, pinned);
  return { report, state };
}

/** A log of `n` leaves, published, anchored, mirrored, and a state pinned on it. */
async function honest(n = 300) {
  const p = new Publisher();
  await p.seal(junk(n));
  await p.publish();
  await p.anchor(NOW - 60);
  p.syncMirror();
  return p;
}

test("an honest log passes and pins its anchor", async () => {
  const p = await honest();
  const { report, state } = await run(p);
  assert.equal(report.verdict, "PASS", report.toText());
  assert.equal(state.size, 300);
  assert.equal(state.origin, "log-staging.emojery.app/g0");
});

test("growth after a pin stays consistent", async () => {
  const p = await honest();
  const first = await run(p);
  await p.seal(junk(500, 300));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const { report, state } = await run(p, first.state);
  assert.equal(report.verdict, "PASS", report.toText());
  assert.equal(state.size, 800);
});

test("a rewritten history fails against the pin", async () => {
  const p = await honest();
  const first = await run(p);
  const q = new Publisher();
  q.key = p.key;
  q.shard = p.shard;
  await q.seal([...junk(299), encodeLeaf({ op: OP.REVOKE, enrollSeq: 9n, reasonCode: 'forged', caseId: new Uint8Array(16), banUntil: 1 })]);
  await q.seal(junk(10, 300));
  await q.publish();
  await q.anchor(NOW);
  q.syncMirror();
  const { report } = await run(q, first.state);
  assert.equal(report.verdict, "FAIL");
  assert.match(report.failures.join("\n"), /not consistent/);
});

test("a hash tile that does not match the checkpoint fails", async () => {
  const p = await honest();
  const tile = p.bucket.get("g0/tile/0/001.p/44");
  const bad = new Uint8Array(tile);
  bad[0] ^= 1;
  p.bucket.set("g0/tile/0/001.p/44", bad);
  const { report } = await run(p);
  assert.equal(report.verdict, "FAIL");
});

test("a split view: the mirror holds another anchor of the same size", async () => {
  const p = await honest();
  const q = new Publisher();
  q.key = p.key;
  q.shard = p.shard;
  await q.seal([...junk(299), encodeLeaf({ op: OP.REVOKE, enrollSeq: 9n, reasonCode: 'other', caseId: new Uint8Array(16), banUntil: 1 })]);
  await q.publish();
  await q.anchor(NOW - 60);
  p.mirror.set("g0/anchors/300.json", q.bucket.get("g0/anchors/300.json"));
  p.mirror.set("g0/anchors/latest.json", q.bucket.get("g0/anchors/latest.json"));
  const { report } = await run(p);
  assert.equal(report.verdict, "FAIL");
  assert.match(report.failures.join("\n"), /split view/);
});

test("a mirror that lags is a note; an anchor kept out of the mirror fails", async () => {
  const p = await honest();
  await p.seal(junk(10, 300));
  await p.publish();
  await p.anchor(NOW - 30);
  const lag = await run(p);
  assert.equal(lag.report.verdict, "PASS", lag.report.toText());
  assert.match(lag.report.warnings.join("\n"), /mirror lags/);
  // The mirror moves on past 310 without ever holding anchor 310.
  const skipped = p.bucket.get("g0/anchors/310.json");
  await p.seal(junk(10, 310));
  await p.publish();
  await p.anchor(NOW + 4000);
  p.syncMirror();
  p.mirror.delete("g0/anchors/310.json");
  p.bucket.set("g0/anchors/latest.json", skipped);
  p.bucket.set("g0/checkpoint", utf8(await p.checkpointNote(320)));
  const { report } = await run(p, undefined, NOW + 4100);
  assert.equal(report.verdict, "FAIL", report.toText());
  assert.match(report.failures.join("\n"), /missing from the mirror/);
});

test("the mirror's lag is how long the bucket has held the anchor it lacks", async () => {
  // A day of quiet, then a new anchor: the mirror is a day behind in anchoredAt, minutes in time.
  const p = new Publisher();
  await p.seal(junk(300));
  await p.publish();
  await p.anchor(NOW - 86400);
  p.syncMirror();
  await p.seal(junk(10, 300));
  await p.publish();
  await p.anchor(NOW - 600);
  const fresh = await run(p);
  assert.equal(fresh.report.verdict, "PASS", fresh.report.toText());
  assert.match(fresh.report.warnings.join("\n"), /the mirror lags: its newest anchor is 300, the bucket's is 310/);
  const stale = await run(p, undefined, NOW - 600 + 3 * 3600);
  assert.equal(stale.report.verdict, "WAIT", stale.report.toText());
  assert.match(stale.report.waits.join("\n"), /^anchor 310 has been in the bucket for 3 h 0 min and is not in the mirror yet$/m);
});

test("an unanchored tail is a note, then a WAIT after two intervals", async () => {
  const p = await honest();
  const first = await run(p);
  await p.seal(junk(5, 300));
  await p.publish();
  const soon = await run(p, first.state, NOW + 60);
  assert.equal(soon.report.verdict, "PASS");
  const later = await run(p, soon.state, NOW + 60 + 2 * 1800 + 1);
  assert.equal(later.report.verdict, "WAIT", later.report.toText());
});

test("an unknown anchor kind waits", async () => {
  const p = await honest();
  const a = JSON.parse(new TextDecoder().decode(p.bucket.get("g0/anchors/latest.json")));
  a.kind = "future-v9";
  p.bucket.set("g0/anchors/latest.json", utf8(JSON.stringify(a)));
  p.mirror.clear();
  const { report } = await run(p);
  assert.equal(report.verdict, "WAIT", report.toText());
});

test("a rewind is reported; the shared prefix keeps its old paths", async () => {
  const p = await honest(600);
  const first = await run(p);
  await p.rewind(512, "database incident");
  await p.seal(junk(20, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const { report, state } = await run(p, first.state);
  assert.equal(report.verdict, "PASS", report.toText());
  assert.match(report.info.join("\n"), /g0 closed .* at size 512 \(database incident\); 88 later entries were not carried over, 88 of them anchored/);
  // The mirror already holds the rewind: the run that copied it was the one to warn.
  assert.doesNotMatch(report.warnings.join("\n"), /dropped/);
  assert.equal(state.origin, "log-staging.emojery.app/g1");
  p.mirror.delete("index.json");
  const unseen = await run(p, first.state);
  assert.match(unseen.report.warnings.join("\n"), /a rewind dropped 88 published entries of log-staging.emojery.app\/g0, 88 of them anchored/);
  assert.ok(p.bucket.has("g0/tile/entries/001"));
  assert.ok(p.bucket.has("g1/tile/entries/002.p/20"));
});

test("a rewind that understates M fails", async () => {
  const p = await honest(600);
  const first = await run(p);
  const realM = p.leaves.length;
  p.leaves.length = 550;
  p.hashes.length = 550;
  await p.rewind(512, "database incident");
  assert.notEqual(realM, 550);
  await p.seal(junk(5, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const { report } = await run(p, first.state);
  assert.equal(report.verdict, "FAIL", report.toText());
  assert.match(report.failures.join("\n"), /M = 550/);
});


test("a broken anchor chain fails", async () => {
  const p = await honest();
  const first = await run(p);
  await p.seal(junk(10, 300));
  await p.publish();
  await p.anchor(NOW - 20);
  await p.seal(junk(10, 310));
  await p.publish();
  await p.anchor(NOW - 10);
  p.syncMirror();
  p.bucket.delete("g0/anchors/310.json");
  p.mirror.delete("g0/anchors/310.json");
  const { report } = await run(p, first.state);
  assert.equal(report.verdict, "FAIL", report.toText());
  assert.match(report.failures.join("\n"), /chain is broken/);
});

test("an anchor in a shard this verifier does not pin does not count", async () => {
  const p = await honest();
  const report = new Report();
  const state = await fastCheck({ logName: p.logName, pins: p.pins, bucket: p.host("bucket"), mirror: p.host("mirror"), report, now: NOW, shards: [] }, undefined);
  assert.equal(state, undefined);
  assert.match(report.info.join("\n"), /does not pin/);
  assert.notEqual(report.verdict, "FAIL");
});

test("an unreadable mirror, or one far behind, is a WAIT", async () => {
  const p = await honest();
  const report = new Report();
  await fastCheck({ logName: p.logName, pins: p.pins, bucket: p.host("bucket"), mirror: { get: async () => ({ ok: false, missing: false, status: 503 }) }, report, now: NOW, shards: [p.shard.pin] }, undefined);
  assert.equal(report.verdict, "WAIT", report.toText());
  await p.seal(junk(10, 300));
  await p.publish();
  await p.anchor(NOW + 5 * 1800);
  const behind = await run(p, undefined, NOW + 5 * 1800 + 3 * 3600);
  assert.equal(behind.report.verdict, "WAIT", behind.report.toText());
});

test("a rewind hidden from the bucket's index.json fails", async () => {
  const p = await honest(600);
  await p.rewind(512, "database incident");
  await p.seal(junk(20, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  p.bucket.set("index.json", utf8(JSON.stringify({ records: [] })));
  const { report } = await run(p);
  assert.equal(report.verdict, "FAIL", report.toText());
  assert.match(report.failures.join("\n"), /hidden/);
});

test("a rewind that rewrites the shared prefix fails", async () => {
  const p = await honest(600);
  // The new generation forks at 512 but starts from a different leaf 100.
  await p.rewind(512, "database incident");
  p.leaves[100] = encodeLeaf({ op: OP.REVOKE, enrollSeq: 1n, reasonCode: "rewritten", caseId: new Uint8Array(16), banUntil: 3 });
  p.hashes[100] = await (await import("@emojery/shared/core")).leafHash(p.leaves[100]);
  // ...and the record claims the rewritten root at N.
  p.records.pop();
  const rec = { origin: `${p.logName}/g1`, forkedFrom: `${p.logName}/g0`, at: 1790000000000, n: 512, rootN: await p.root(512), m: 600, rootM: new Uint8Array(32), reason: "database incident" };
  const { rewindText } = await import("@emojery/shared/core");
  const { sign } = await import("./helpers/publisher.js");
  p.records.push({ kind: "rewind", note: await sign(rewindText(rec), p.logName, p.key.sk, p.key.pk) });
  p.bucket.set("index.json", utf8(JSON.stringify({ records: p.records })));
  await p.seal(junk(5, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const { report } = await run(p);
  assert.equal(report.verdict, "FAIL", report.toText());
});

test("a key rotated at a rewind: the closed generation verifies under the old key, the new one under the new", async () => {
  const p = await honest(600);
  const first = await run(p);
  p.rotateKey({ atNextGeneration: true });
  await p.rewind(600, "key rotation");
  await p.seal(junk(20, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const { report, state } = await run(p, first.state);
  assert.equal(report.verdict, "PASS", report.toText());
  assert.equal(state.origin, "log-staging.emojery.app/g1");
  assert.equal(p.pins.logKeys.length, 2);
});

test("a key rotated inside a generation covers the checkpoints from its size on", async () => {
  const p = await honest(300);
  const first = await run(p);
  p.rotateKey();
  await p.seal(junk(20, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const { report, state } = await run(p, first.state);
  assert.equal(report.verdict, "PASS", report.toText());
  assert.equal(state.size, 320);
});

test("a rewind record signed by a key not pinned for the generation it opens fails", async () => {
  const p = await honest(600);
  const first = await run(p);
  p.rotateKey({ atNextGeneration: true });
  await p.rewind(600, "key rotation");
  await p.seal(junk(20, 1000));
  await p.publish();
  await p.anchor(NOW);
  p.syncMirror();
  const pins = { ...p.pins, logKeys: p.pins.logKeys.slice(0, 1) };
  const report = new Report();
  await assert.rejects(fastCheck({ logName: p.logName, pins, bucket: p.host("bucket"), mirror: p.host("mirror"), report, now: NOW, shards: [p.shard.pin] }, first.state));
});
