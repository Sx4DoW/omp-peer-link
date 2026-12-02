// Plain script, run with: bun test/core.test.ts. Loopback 127.0.0.1 only (works on Linux, macOS, Windows).
import { buildConfig, type Config, type Inbound, resolveProject, sendOnce, startListener } from "../src/core";

const TOKEN = "x".repeat(20);
const ok = (c: boolean, m: string) => {
	console.log(c ? "PASS" : "FAIL", m);
	if (!c) process.exitCode = 1;
};
const mk = (port: number, peers: Config["peers"], token = TOKEN): Config => ({
	self: "t",
	bind: "127.0.0.1",
	token,
	peers,
	projects: { proj: { port } },
	wake: [],
});
const sender = (port: number, token = TOKEN) => mk(port, { bob: "127.0.0.1" }, token);
const receiver = (port: number, peers: Config["peers"] = { alice: "127.0.0.1" }) => mk(port, peers);
const throws = (fn: () => unknown) => {
	try {
		fn();
		return false;
	} catch {
		return true;
	}
};

const got: Inbound[] = [];
let r = await sendOnce(sender(17501), "bob", "proj", "id0", "hi", 800);
ok(r.kind === "unreachable", "offline -> unreachable");

const l = startListener(receiver(17501), "proj", m => got.push(m));
r = await sendOnce(sender(17501), "bob", "proj", "id1", "ciao", 2000);
ok(r.kind === "delivered" && got.length === 1 && got[0].from === "alice" && got[0].text === "ciao", "delivered, sender identified by IP");
r = await sendOnce(sender(17501), "bob", "proj", "id1", "ciao", 2000);
ok(r.kind === "delivered" && got.length === 1, "retry of same id deduped");
r = await sendOnce(sender(17501, "y".repeat(20)), "bob", "proj", "id2", "x", 2000);
ok(r.kind === "rejected" && /401/.test(r.reason), "bad token rejected");
r = await sendOnce(sender(17501), "bob", "proj", "id3", "x".repeat(16_001), 2000);
ok(r.kind === "rejected" && /413/.test(r.reason), "oversize rejected");
ok(throws(() => startListener(receiver(17501), "proj", () => {})), "second listener on same port throws");
l.stop();

const l2 = startListener(receiver(17502, { someoneelse: "10.9.9.9" }), "proj", m => got.push(m));
r = await sendOnce(sender(17502), "bob", "proj", "id4", "x", 2000);
ok(r.kind === "rejected" && /403/.test(r.reason), "unknown source IP rejected");
l2.stop();

let failing = true;
const l3 = startListener(receiver(17503), "proj", () => {
	if (failing) throw new Error("busy");
});
r = await sendOnce(sender(17503), "bob", "proj", "id5", "x", 2000);
ok(r.kind === "unreachable", "handler failure -> 503 -> retryable");
failing = false;
r = await sendOnce(sender(17503), "bob", "proj", "id5", "x", 2000);
ok(r.kind === "delivered", "same id succeeds after recovery");
l3.stop();

const rp = mk(1, {});
rp.projects = { proj: { port: 1 }, win: { port: 2, dir: "C:\\Users\\Dev\\Work\\Backend\\" } };
ok(resolveProject(rp, "/home/dev/work/Proj") === "proj", "project by cwd basename");
ok(resolveProject(rp, "C:\\Users\\Dev\\Work\\PROJ") === "proj", "Windows path, case-insensitive basename");
ok(resolveProject(rp, "c:\\users\\dev\\work\\backend\\src") === "win", "Windows dir match: backslashes, case, trailing slash");
ok(resolveProject(rp, "C:\\Users\\Dev\\Work\\Backend-old") === undefined, "dir prefix needs a path boundary");
ok(resolveProject(rp, "/tmp") === undefined, "no match -> undefined");

const built = buildConfig(["self=ann", "bind=10.0.0.2", "peer=bob@10.0.0.3", "project=proj:7501", "project=win:7502:C:\\w\\api", "wake=proj"]);
ok(built.token.length >= 32 && built.peers.bob === "10.0.0.3" && built.projects.win.dir === "C:\\w\\api" && built.wake?.[0] === "proj", "buildConfig parses words, Windows dir, generates token");
ok(throws(() => buildConfig(["self=a", "bind=0.0.0.0", "project=p:1"])), "buildConfig rejects wildcard bind");
ok(throws(() => buildConfig(["self=a", "bind=10.0.0.2", "project=p:99999"])), "buildConfig rejects bad port");
ok(throws(() => buildConfig(["self=a", "bind=10.0.0.2", "peer=nope", "project=p:1"])), "buildConfig rejects malformed peer");
ok(throws(() => buildConfig(["self=a", "bind=10.0.0.2", "token=short", "project=p:1"])), "buildConfig rejects short token");
