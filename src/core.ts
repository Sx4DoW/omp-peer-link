import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
import { stripHidden } from "./sandbox";

export type PortRange = [low: number, high: number];

export interface PeerConfig {
	/** Host name or IP address the peer's listeners can be reached at. */
	host: string;
	/** 32-byte key shared with this peer only (base64url). Authenticates and encrypts every message, in both directions. */
	key: string;
	/** Port range that peer's sessions listen on, when it differs from `range` (e.g. port forwarding). */
	range?: PortRange;
}

export interface Config {
	/** This person's name. Each peer must list you under exactly this name. */
	self: string;
	/** Address to listen on; all interfaces when omitted. */
	bind?: string;
	/** name -> how to reach that peer and the key you share with them. */
	peers: Record<string, PeerConfig>;
	/** Ports sessions listen on (a session takes the first free one) and that are probed on peers. Default 7500-7519. */
	range?: PortRange;
	/** Listen as soon as a session starts. Default off: a session listens only after `/peer-on`. */
	autostart?: boolean;
	/** Whether an incoming message starts an agent turn by default. Default off: it only lands in context. */
	wake?: boolean;
	/**
	 * What happens to a tool that is not read-only while the session holds untrusted peer input:
	 * "ask" the user (default), "block" it, or "off" (no gate).
	 */
	sandbox?: "ask" | "block" | "off";
	/** Keep gating until `/peer-trust`, not just until the user's next message. Default false. */
	sticky?: boolean;
}

/** Read at call time, so PEER_LINK_CONFIG set after the module loaded (tests, launchers) is honored. */
export const configPath = () => process.env.PEER_LINK_CONFIG ?? join(homedir(), ".agents", "peer-link.json");
export const DEFAULT_RANGE: PortRange = [7500, 7519];
export const MAX_TEXT = 16_000;
/** Requests older (or newer) than this are refused, which bounds replay. */
export const MAX_SKEW_MS = 5 * 60_000;

const KEY_RE = /^[A-Za-z0-9_-]{43}$/;

export async function loadConfig(path = configPath()): Promise<Config> {
	return validateConfig(JSON.parse(await Bun.file(path).text()), path);
}

function validRange(r: unknown): r is PortRange {
	return (
		Array.isArray(r) &&
		r.length === 2 &&
		r.every(p => Number.isInteger(p) && p >= 1 && p <= 65535) &&
		r[0] <= r[1] &&
		r[1] - r[0] < 256
	);
}

function validateConfig(raw: Partial<Config>, source: string): Config {
	const fail = (m: string): never => {
		throw new Error(`${source}: ${m}`);
	};
	if (!raw.self || typeof raw.self !== "string") fail("`self` missing");
	if (raw.bind !== undefined && (!raw.bind || typeof raw.bind !== "string")) fail("`bind` must be an address");
	if (!raw.peers || typeof raw.peers !== "object") fail("`peers` missing");
	if (raw.range !== undefined && !validRange(raw.range)) fail("`range` must be [low, high] ports, at most 256 wide");
	if (raw.sandbox !== undefined && !["ask", "block", "off"].includes(raw.sandbox)) fail("`sandbox` must be ask, block or off");
	for (const [name, p] of Object.entries(raw.peers)) {
		if (!p?.host || typeof p.host !== "string") fail(`peer ${name}: \`host\` missing`);
		if (typeof p.key !== "string" || !KEY_RE.test(p.key)) fail(`peer ${name}: \`key\` must be 32 bytes, base64url (43 chars)`);
		if (p.range !== undefined && !validRange(p.range)) fail(`peer ${name}: \`range\` must be [low, high] ports, at most 256 wide`);
	}
	return raw as Config;
}

/**
 * Builds a config from `key=value` words: self=, bind= (optional), peer=name@host (repeatable),
 * key:<peer>=<key> (the key you already share with that peer; generated if absent),
 * range=low-high, autostart=true, wake=true, sandbox=ask|block|off, sticky=true.
 */
export function buildConfig(words: string[]): Config {
	const raw: Config = { self: "", peers: {} };
	const keys = new Map<string, string>();
	for (const word of words) {
		const eq = word.indexOf("=");
		const key = word.slice(0, eq);
		const value = word.slice(eq + 1);
		if (eq < 1 || !value) throw new Error(`bad argument "${word}", expected key=value`);
		if (key === "self") raw.self = value;
		else if (key === "bind") raw.bind = value;
		else if (key === "autostart") raw.autostart = value === "true";
		else if (key === "wake") raw.wake = value === "true";
		else if (key === "sticky") raw.sticky = value === "true";
		else if (key === "sandbox") raw.sandbox = value as Config["sandbox"];
		else if (key.startsWith("key:")) keys.set(key.slice(4), value);
		else if (key === "range") {
			const m = value.match(/^(\d+)-(\d+)$/);
			if (!m) throw new Error(`range must be low-high, got "${value}"`);
			raw.range = [Number(m[1]), Number(m[2])];
		} else if (key === "peer") {
			const at = value.indexOf("@");
			if (at < 1 || at === value.length - 1) throw new Error(`peer must be name@host, got "${value}"`);
			raw.peers[value.slice(0, at)] = { host: value.slice(at + 1), key: "" };
		} else throw new Error(`unknown key "${key}"`);
	}
	for (const name of keys.keys()) {
		if (!raw.peers[name]) throw new Error(`key:${name} given but there is no peer=${name}@host`);
	}
	for (const [name, peer] of Object.entries(raw.peers)) peer.key = keys.get(name) ?? randomBytes(32).toString("base64url");
	return validateConfig(raw, "peer-init");
}

/** Letters, digits, `.`, `_`, `-` only, at most 40 chars: safe to show, log and put in a prompt. */
export function sanitizeAlias(s: string): string {
	return s.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "session";
}

/** The session's name if it has one, else the last folder of its cwd (Windows or POSIX separators). */
export function defaultAlias(sessionName: string | undefined, cwd: string): string {
	return sanitizeAlias(sessionName?.trim() || cwd.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "");
}

export interface Sealed {
	n: string;
	c: string;
}

/**
 * AES-256-GCM. `aad` binds the ciphertext to a direction ("req:<from>><to>" / "res:..."), so a captured
 * request cannot be replayed back at its sender and a reply cannot pass for a request.
 */
export function seal(key: Buffer, aad: string, payload: object): Sealed {
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	cipher.setAAD(Buffer.from(aad));
	const body = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
	return { n: iv.toString("base64url"), c: Buffer.concat([body, cipher.getAuthTag()]).toString("base64url") };
}

/** Undefined for anything that is not a valid sealed object under this key and aad. */
export function open(key: Buffer, aad: string, env: unknown): Record<string, unknown> | undefined {
	try {
		const { n, c } = env as Sealed;
		if (typeof n !== "string" || typeof c !== "string") return undefined;
		const iv = Buffer.from(n, "base64url");
		const raw = Buffer.from(c, "base64url");
		if (iv.length !== 12 || raw.length < 16) return undefined;
		const decipher = createDecipheriv("aes-256-gcm", key, iv);
		decipher.setAAD(Buffer.from(aad));
		decipher.setAuthTag(raw.subarray(raw.length - 16));
		const plain = Buffer.concat([decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
		const parsed = JSON.parse(plain.toString("utf8"));
		return parsed && typeof parsed === "object" ? parsed : undefined;
	} catch {
		return undefined;
	}
}

export interface Inbound {
	from: string;
	/** The sender's session alias, if it gave one: reply with `session=<as>`. */
	as?: string;
	id: string;
	text: string;
}

export interface Listener {
	port: number;
	alias: string;
	stop(): void;
}

/**
 * Listens on the first free port of the range (cfg.bind, or all interfaces) as session `alias`.
 * Throws when the range is full. Every request is `POST /v1` with a body sealed under the sender's key;
 * anything that does not authenticate gets the same 401. `hello` answers with the alias (so peers can list
 * sessions); `msg` must name this alias or gets a 409 (the port now belongs to another session).
 * `onMessage` may throw: the sender then gets a 503 and retries; the id is not marked as seen.
 */
export function startListener(cfg: Config, alias: string, onMessage: (m: Inbound) => void): Listener {
	const seen = new Set<string>();
	const keys = new Map(Object.entries(cfg.peers).map(([name, p]) => [name, Buffer.from(p.key, "base64url")]));
	const [low, high] = cfg.range ?? DEFAULT_RANGE;

	const fetchHandler = async (req: Request): Promise<Response> => {
		if (req.method !== "POST" || new URL(req.url).pathname !== "/v1") return new Response("not found", { status: 404 });
		let body: { from?: unknown };
		try {
			body = await req.json();
		} catch {
			return new Response("bad request", { status: 400 });
		}
		const from = typeof body.from === "string" ? body.from : "";
		const key = keys.get(from);
		const msg = key ? open(key, `req:${from}>${cfg.self}`, body) : undefined;
		if (!key || !msg || typeof msg.id !== "string" || typeof msg.ts !== "number" || Math.abs(Date.now() - msg.ts) > MAX_SKEW_MS) {
			return new Response("unauthorized", { status: 401 });
		}
		const id = msg.id;
		const reply = (extra: object = {}) => Response.json(seal(key, `res:${from}>${cfg.self}`, { ok: true, id, ...extra }));
		if (msg.kind === "hello") return reply({ alias });
		if (msg.kind !== "msg" || typeof msg.text !== "string" || !msg.text) return new Response("bad request", { status: 400 });
		if (msg.session !== alias) return new Response("session changed", { status: 409 });
		if (msg.text.length > MAX_TEXT) return new Response("too large", { status: 413 });
		if (seen.has(`${from}:${id}`)) return reply();
		try {
			onMessage({ from, as: typeof msg.as === "string" ? sanitizeAlias(msg.as) : undefined, id, text: msg.text });
		} catch {
			return new Response("session unavailable", { status: 503 });
		}
		seen.add(`${from}:${id}`);
		if (seen.size > 500) seen.delete(seen.values().next().value as string);
		return reply();
	};

	for (let port = low; port <= high; port++) {
		try {
			const server = Bun.serve({ hostname: cfg.bind ?? "0.0.0.0", port, maxRequestBodySize: 64 * 1024, fetch: fetchHandler });
			return { port, alias, stop: () => void server.stop(true) };
		} catch {
			// port taken by another session or program: try the next one
		}
	}
	throw new Error(`no free port in ${low}-${high}`);
}

export type SendResult =
	| { kind: "delivered" }
	| { kind: "unreachable"; reason: string }
	| { kind: "rejected"; reason: string };

type Exchange = { ok: true; reply: Record<string, unknown> } | { ok: false; result: SendResult };

const STATUS_TEXT: Record<number, string> = {
	400: "bad request",
	401: "unauthorized",
	404: "not found",
	409: "session changed",
	413: "too large",
	503: "session unavailable",
};
/** One sealed request/reply with `to` at `port`. The reply must authenticate under the shared key and echo the id. */
async function exchange(
	cfg: Config,
	to: string,
	port: number,
	kind: "hello" | "msg",
	callId: string,
	extra: object,
	timeoutMs: number,
): Promise<Exchange> {
	const peer = cfg.peers[to];
	const key = Buffer.from(peer.key, "base64url");
	const host = peer.host.includes(":") && !peer.host.startsWith("[") ? `[${peer.host}]` : peer.host;
	const sealed = seal(key, `req:${cfg.self}>${to}`, { kind, id: callId, ts: Date.now(), ...extra });
	let res: Response;
	try {
		res = await fetch(`http://${host}:${port}/v1`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ from: cfg.self, ...sealed }),
			redirect: "error",
			signal: AbortSignal.timeout(timeoutMs),
		});
	} catch (e) {
		return { ok: false, result: { kind: "unreachable", reason: stripHidden(e instanceof Error ? e.message : String(e)).slice(0, 120) } };
	}
	if (!res.ok) {
		// Never echo the body: whoever answers on that port wrote it, and this text reaches the agent's context.
		const reason = `${res.status} ${STATUS_TEXT[res.status] ?? "error"}`;
		if (res.status >= 500 || res.status === 409) return { ok: false, result: { kind: "unreachable", reason } };
		const hint =
			res.status === 401 ? ` (does ${to} list you as "${cfg.self}" with the same key, and is its clock within 5 min of yours?)` : "";
		return { ok: false, result: { kind: "rejected", reason: reason + hint } };
	}
	const reply = open(key, `res:${cfg.self}>${to}`, await res.json().catch(() => undefined));
	if (reply?.ok === true && reply.id === callId) return { ok: true, reply };
	return { ok: false, result: { kind: "rejected", reason: "reply failed authentication" } };
}

export interface Found {
	port: number;
	alias: string;
}

/**
 * Probes every port of the peer's range in parallel with an authenticated `hello`; sessions answer with their alias.
 * `rejected` is the first authentication-type failure (wrong name or key), so it is not mistaken for "offline".
 */
export async function discover(cfg: Config, to: string, timeoutMs = 1500): Promise<{ sessions: Found[]; rejected?: string }> {
	const [low, high] = cfg.peers[to].range ?? cfg.range ?? DEFAULT_RANGE;
	const ports = Array.from({ length: high - low + 1 }, (_, i) => low + i);
	const results = await Promise.all(ports.map(async port => ({ port, r: await exchange(cfg, to, port, "hello", randomUUID(), {}, timeoutMs) })));
	const sessions: Found[] = [];
	let rejected: string | undefined;
	for (const { port, r } of results) {
		if (r.ok && typeof r.reply.alias === "string") sessions.push({ port, alias: sanitizeAlias(r.reply.alias) });
		else if (!r.ok && r.result.kind === "rejected") rejected ??= r.result.reason;
	}
	return { sessions, rejected };
}

/** Which session to talk to: `session` by alias or port; else the one with my own alias, else the only one. */
function pick(found: Found[], to: string, session: string | undefined, mine: string | undefined): Found | string {
	const list = found.map(f => `${f.alias} (port ${f.port})`).join(", ");
	if (session) {
		const wanted = session.toLowerCase();
		const hits = found.filter(f => String(f.port) === wanted || f.alias.toLowerCase() === wanted);
		if (hits.length === 1) return hits[0];
		return hits.length ? `several sessions named "${session}" on ${to}: ${list}; pass the port instead` : `no session "${session}" on ${to}; active: ${list}`;
	}
	const same = found.filter(f => mine && f.alias.toLowerCase() === mine.toLowerCase());
	if (same.length === 1) return same[0];
	if (found.length === 1) return found[0];
	return `${to} has several sessions, say which: ${list}`;
}

export interface SendOptions {
	/** Target session on the peer, by alias or port. Omit to use the one named like `from`, or the only one. */
	session?: string;
	/** The sender's own session alias: tells the receiver where to reply. */
	from?: string;
}

/**
 * Finds the peer's sessions, picks one, then delivers and waits for the authenticated ack.
 * Nothing found is `unreachable` (peer offline, or no session listening yet), so the caller can retry.
 * Retry-safe: the receiver dedupes by id.
 */
export async function sendOnce(cfg: Config, to: string, id: string, text: string, opts: SendOptions = {}, timeoutMs = 3000): Promise<SendResult> {
	if (!cfg.peers[to]) return { kind: "rejected", reason: `unknown peer ${to}` };
	const { sessions, rejected } = await discover(cfg, to, Math.min(timeoutMs, 1500));
	if (!sessions.length) {
		return rejected
			? { kind: "rejected", reason: rejected }
			: { kind: "unreachable", reason: `no peer-link session found on ${to} (offline, or none ran /peer-on)` };
	}
	const target = pick(sessions, to, opts.session, opts.from);
	if (typeof target === "string") return { kind: "rejected", reason: target };
	const r = await exchange(cfg, to, target.port, "msg", id, { text, session: target.alias, as: opts.from }, timeoutMs);
	return r.ok ? { kind: "delivered" } : r.result;
}
