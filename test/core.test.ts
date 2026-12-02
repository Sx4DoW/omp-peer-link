import { sendOnce, startListener, resolveProject, type Config, type Inbound } from "../src/core";
const mk = (self: string, bind: string, peers: Config["peers"], token = "x".repeat(20)): Config =>
  ({ self, bind, token, peers, projects: { proj: { port: 17501 } }, wake: [] });
const ok = (c: boolean, m: string) => { console.log(c ? "PASS" : "FAIL", m); if (!c) process.exitCode = 1; };

const A = mk("alice", "127.0.0.2", { bob: "127.0.0.3" });
const B = mk("bob", "127.0.0.3", { alice: ["127.0.0.1", "127.0.0.2"] });
const got: Inbound[] = [];

// offline first
let r = await sendOnce(A, "bob", "proj", "id0", "hi", 800);
ok(r.kind === "unreachable", `offline -> unreachable (${JSON.stringify(r)})`);

const l = startListener(B, "proj", m => got.push(m));
r = await sendOnce(A, "bob", "proj", "id1", "ciao", 2000);
ok(r.kind === "delivered" && got.length === 1 && got[0].from === "alice" && got[0].text === "ciao", "delivered, sender identified by IP");
r = await sendOnce(A, "bob", "proj", "id1", "ciao", 2000);
ok(r.kind === "delivered" && got.length === 1, "retry of same id deduped");
r = await sendOnce({ ...A, token: "y".repeat(20) }, "bob", "proj", "id2", "x", 2000);
ok(r.kind === "rejected" && /401/.test((r as any).reason), "bad token rejected");
r = await sendOnce(A, "bob", "proj", "id3", "x".repeat(16_001), 2000);
ok(r.kind === "rejected" && /413/.test((r as any).reason), "oversize rejected");
const C = { ...B, peers: { someoneelse: "10.9.9.9" } };
const l2 = startListener({ ...C, bind: "127.0.0.4" }, "proj", m => got.push(m));
r = await sendOnce({ ...A, peers: { bob: "127.0.0.4" } }, "bob", "proj", "id4", "x", 2000);
ok(r.kind === "rejected" && /403/.test((r as any).reason), "unknown source IP rejected");
l2.stop();
let failing = true;
const l3 = startListener({ ...B, bind: "127.0.0.5" }, "proj", () => { if (failing) throw new Error("busy"); });
r = await sendOnce({ ...A, peers: { bob: "127.0.0.5" } }, "bob", "proj", "id5", "x", 2000);
ok(r.kind === "unreachable", "handler failure -> 503 -> retryable");
failing = false;
r = await sendOnce({ ...A, peers: { bob: "127.0.0.5" } }, "bob", "proj", "id5", "x", 2000);
ok(r.kind === "delivered", "same id succeeds after recovery");
l3.stop();
let threw = false; try { startListener(B, "proj", () => {}); } catch { threw = true; }
ok(threw, "second listener on same port throws");
l.stop();
ok(resolveProject(A, "/home/dev/work/Proj") === "proj" && resolveProject(A, "/tmp") === undefined, "resolveProject by basename");
