// Plain script, run with: bun test/core.test.ts. Loopback 127.0.0.1 only (works on Linux, macOS, Windows).
import { randomBytes } from "node:crypto";
import { buildConfig, type Config, type Inbound, open, resolveProject, seal, sendOnce, startListener } from "../src/core";

const genKey = () => randomBytes(32).toString("base64url");
const ok = (c: boolean, m: string) => {
	console.log(c ? "PASS" : "FAIL", m);
	if (!c) process.exitCode = 1;
};
const throws = (fn: () => unknown) => {
	try {
		fn();
		return false;
	} catch {
		return true;
	}
};

/** alice (sender) and bob (receiver) share KEY; each config names the other under the name the other uses for itself. */
const KEY = genKey();
const alice = (port: number, key = KEY, extra: Partial<Config["peers"][string]> = {}): Config => ({
	self: "alice",
	peers: { bob: { host: "127.0.0.1", key, ...extra } },
	projects: { proj: { port } },
});
const bob = (port: number, bind?: string): Config => ({
	self: "bob",
	bind,
	peers: { alice: { host: "127.0.0.1", key: KEY } },
	projects: { proj: { port } },
});

/** Posts a hand-built request, as an attacker who captured traffic (or holds the key) could. */
async function post(port: number, from: string, aad: string, payload: object, key = Buffer.from(KEY, "base64url")) {
	const res = await fetch(`http://127.0.0.1:${port}/v1`, {
		method: "POST",
		body: JSON.stringify({ from, ...seal(key, aad, payload) }),
	});
	return res.status;
}
const fresh = (over: object = {}) => ({ kind: "msg", id: crypto.randomUUID(), project: "proj", ts: Date.now(), text: "hi", ...over });

const got: Inbound[] = [];
let r = await sendOnce(alice(17501), "bob", "proj", "id0", "hi", 800);
ok(r.kind === "unreachable", "offline -> unreachable");

const l = startListener(bob(17501), "proj", m => got.push(m));
r = await sendOnce(alice(17501), "bob", "proj", "id1", "ciao", 2000);
ok(r.kind === "delivered" && got.length === 1 && got[0].from === "alice" && got[0].text === "ciao", "delivered (default bind), sender authenticated by key");
r = await sendOnce(alice(17501), "bob", "proj", "id1", "ciao", 2000);
ok(r.kind === "delivered" && got.length === 1, "retry of same id deduped");
r = await sendOnce(alice(17501, genKey()), "bob", "proj", "id2", "x", 2000);
ok(r.kind === "rejected" && /401/.test(r.reason) && /same key/.test(r.reason), "wrong key rejected with hint");
const stranger = alice(17501);
stranger.self = "mallory";
r = await sendOnce(stranger, "bob", "proj", "id3", "x", 2000);
ok(r.kind === "rejected" && /401/.test(r.reason), "sender not listed by receiver rejected");
r = await sendOnce(alice(17501), "bob", "proj", "id4", "x".repeat(16_001), 2000);
ok(r.kind === "rejected" && /413/.test(r.reason), "oversize rejected");
ok(throws(() => startListener(bob(17501), "proj", () => {})), "second listener on same port throws");
ok(got.length === 1, "nothing rejected reached the session");

ok((await post(17501, "alice", "req:alice>bob", fresh())) === 200, "hand-built valid request is accepted (sanity)");
ok((await post(17501, "alice", "req:alice>bob", fresh({ ts: Date.now() - 6 * 60_000 }))) === 401, "stale request (replay window) rejected");
ok((await post(17501, "alice", "req:alice>bob", fresh({ ts: Date.now() + 6 * 60_000 }))) === 401, "future-dated request rejected");
ok((await post(17501, "alice", "req:alice>bob", fresh({ project: "other" }))) === 401, "request for another project rejected");
ok((await post(17501, "bob", "req:alice>bob", fresh())) === 401, "reflected request (direction swapped) rejected");
ok((await post(17501, "alice", "res:alice>bob", fresh())) === 401, "reply replayed as a request rejected");
const tampered = seal(Buffer.from(KEY, "base64url"), "req:alice>bob", fresh());
tampered.c = `${tampered.c.slice(0, -4)}AAAA`;
const tres = await fetch("http://127.0.0.1:17501/v1", { method: "POST", body: JSON.stringify({ from: "alice", ...tampered }) });
ok(tres.status === 401, "tampered ciphertext rejected");
ok((await fetch("http://127.0.0.1:17501/v1")).status === 404, "GET is not served");
l.stop();

// Message text never appears on the wire in clear.
let wire = "";
const sniff = Bun.serve({
	hostname: "127.0.0.1",
	port: 17502,
	fetch: async req => {
		wire += await req.text();
		return new Response("down", { status: 503 });
	},
});
await sendOnce(alice(17502), "bob", "proj", "id5", "top-secret-text", 2000);
sniff.stop(true);
ok(wire.length > 0 && !wire.includes("top-secret-text") && !wire.includes("proj"), "text and project are not visible on the wire");

// A peer without the key cannot fake an ack.
const forger = Bun.serve({ hostname: "127.0.0.1", port: 17503, fetch: () => Response.json({ ok: true }) });
r = await sendOnce(alice(17503), "bob", "proj", "id6", "x", 2000);
forger.stop(true);
ok(r.kind === "rejected" && /authentication/.test(r.reason), "forged ack is not taken for delivery");

let failing = true;
const l3 = startListener(bob(17504, "127.0.0.1"), "proj", () => {
	if (failing) throw new Error("busy");
});
r = await sendOnce(alice(17504), "bob", "proj", "id7", "x", 2000);
ok(r.kind === "unreachable", "handler failure -> 503 -> retryable");
failing = false;
r = await sendOnce(alice(17504), "bob", "proj", "id7", "x", 2000);
ok(r.kind === "delivered", "same id succeeds after recovery");
l3.stop();

const l4 = startListener(bob(17506, "127.0.0.1"), "proj", m => got.push(m));
r = await sendOnce(alice(17505, KEY, { ports: { proj: 17506 } }), "bob", "proj", "id8", "x", 2000);
ok(r.kind === "delivered", "per-peer port override (port forwarding)");
l4.stop();

const sealed = seal(Buffer.from(KEY, "base64url"), "a", { x: 1 });
ok(open(Buffer.from(KEY, "base64url"), "a", sealed)?.x === 1 && open(Buffer.from(KEY, "base64url"), "b", sealed) === undefined, "seal/open round trip, aad enforced");

const rp = bob(1);
rp.projects = { proj: { port: 1 }, win: { port: 2, dir: "C:\\Users\\Dev\\Work\\Backend\\" } };
ok(resolveProject(rp, "/home/dev/work/Proj") === "proj", "project by cwd basename");
ok(resolveProject(rp, "C:\\Users\\Dev\\Work\\PROJ") === "proj", "Windows path, case-insensitive basename");
ok(resolveProject(rp, "c:\\users\\dev\\work\\backend\\src") === "win", "Windows dir match: backslashes, case, trailing slash");
ok(resolveProject(rp, "C:\\Users\\Dev\\Work\\Backend-old") === undefined, "dir prefix needs a path boundary");
ok(resolveProject(rp, "/tmp") === undefined, "no match -> undefined");

const k2 = genKey();
const built = buildConfig(["self=ann", "peer=bob@host.example.org", "peer=eve@[::1]", `key:eve=${k2}`, "project=proj:7501", "project=win:7502:C:\\w\\api", "wake=proj"]);
ok(built.peers.bob.host === "host.example.org" && /^[\w-]{43}$/.test(built.peers.bob.key), "buildConfig generates a key for a peer without one");
ok(built.peers.eve.key === k2 && built.peers.eve.host === "[::1]", "buildConfig keeps a supplied key");
ok(built.projects.win.dir === "C:\\w\\api" && built.wake?.[0] === "proj" && built.bind === undefined, "buildConfig parses Windows dir, wake, optional bind");
ok(throws(() => buildConfig(["self=a", "peer=b@h", "project=p:99999"])), "buildConfig rejects bad port");
ok(throws(() => buildConfig(["self=a", "peer=nope", "project=p:1"])), "buildConfig rejects malformed peer");
ok(throws(() => buildConfig(["self=a", "peer=b@h", "key:b=short", "project=p:1"])), "buildConfig rejects a bad key");
ok(throws(() => buildConfig(["self=a", "peer=b@h", `key:zed=${k2}`, "project=p:1"])), "buildConfig rejects a key for an unknown peer");
