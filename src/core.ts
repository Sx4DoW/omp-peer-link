import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";

export interface PeerConfig {
	/** Host name or IP address the peer's listener can be reached at. */
	host: string;
	/** 32-byte key shared with this peer only (base64url). Authenticates and encrypts every message, in both directions. */
	key: string;
	/** Per-project port overrides, for a peer reached through port forwarding. */
	ports?: Record<string, number>;
}

export interface ProjectConfig {
	port: number;
	/** Optional absolute dir; otherwise the project name must equal the cwd's last folder (case-insensitive). */
	dir?: string;
}

export interface Config {
	/** This person's name. Each peer must list you under exactly this name. */
	self: string;
	/** Address to listen on; all interfaces when omitted. */
	bind?: string;
	/** name -> how to reach that peer and the key you share with them. */
	peers: Record<string, PeerConfig>;
	/** project -> listening port (the same on every machine unless a peer overrides it with `ports`) */
	projects: Record<string, ProjectConfig>;
	/** Projects where an incoming message wakes the agent; elsewhere it only lands in context for the next turn. */
	wake?: string[];
}

export const CONFIG_PATH = process.env.PEER_LINK_CONFIG ?? join(homedir(), ".agents", "peer-link.json");
export const MAX_TEXT = 16_000;
/** Requests older (or newer) than this are refused, which bounds replay. */
export const MAX_SKEW_MS = 5 * 60_000;

const KEY_RE = /^[A-Za-z0-9_-]{43}$/;

export async function loadConfig(path = CONFIG_PATH): Promise<Config> {
	return validateConfig(JSON.parse(await Bun.file(path).text()), path);
}

function validateConfig(raw: Partial<Config>, source: string): Config {
	const fail = (m: string): never => {
		throw new Error(`${source}: ${m}`);
	};
	if (!raw.self || typeof raw.self !== "string") fail("`self` missing");
	if (raw.bind !== undefined && (!raw.bind || typeof raw.bind !== "string")) fail("`bind` must be an address");
	if (!raw.peers || typeof raw.peers !== "object") fail("`peers` missing");
	if (!raw.projects || typeof raw.projects !== "object") fail("`projects` missing");
	for (const [name, p] of Object.entries(raw.peers)) {
		if (!p?.host || typeof p.host !== "string") fail(`peer ${name}: \`host\` missing`);
		if (typeof p.key !== "string" || !KEY_RE.test(p.key)) fail(`peer ${name}: \`key\` must be 32 bytes, base64url (43 chars)`);
		for (const [project, port] of Object.entries(p.ports ?? {})) {
			if (!Number.isInteger(port) || port < 1 || port > 65535) fail(`peer ${name}: invalid port for ${project}`);
		}
	}
	for (const [name, p] of Object.entries(raw.projects)) {
		if (!Number.isInteger(p?.port) || p.port < 1 || p.port > 65535) fail(`project ${name}: invalid port`);
	}
	return raw as Config;
}

/**
 * Builds a config from `key=value` words: self=, bind= (optional), peer=name@host (repeatable),
 * key:<peer>=<key> (the key you already share with that peer; generated if absent),
 * project=name:port[:dir] (repeatable), wake=project (repeatable).
 */
export function buildConfig(words: string[]): Config {
	const raw: Config = { self: "", peers: {}, projects: {} };
	const keys = new Map<string, string>();
	const wake: string[] = [];
	for (const word of words) {
		const eq = word.indexOf("=");
		const key = word.slice(0, eq);
		const value = word.slice(eq + 1);
		if (eq < 1 || !value) throw new Error(`bad argument "${word}", expected key=value`);
		if (key === "self") raw.self = value;
		else if (key === "bind") raw.bind = value;
		else if (key === "wake") wake.push(value);
		else if (key.startsWith("key:")) keys.set(key.slice(4), value);
		else if (key === "peer") {
			const at = value.indexOf("@");
			if (at < 1 || at === value.length - 1) throw new Error(`peer must be name@host, got "${value}"`);
			raw.peers[value.slice(0, at)] = { host: value.slice(at + 1), key: "" };
		} else if (key === "project") {
			const m = value.match(/^([^:]+):(\d+)(?::(.+))?$/);
			if (!m) throw new Error(`project must be name:port[:dir], got "${value}"`);
			raw.projects[m[1]] = m[3] ? { port: Number(m[2]), dir: m[3] } : { port: Number(m[2]) };
		} else throw new Error(`unknown key "${key}"`);
	}
	for (const name of keys.keys()) {
		if (!raw.peers[name]) throw new Error(`key:${name} given but there is no peer=${name}@host`);
	}
	for (const [name, peer] of Object.entries(raw.peers)) peer.key = keys.get(name) ?? randomBytes(32).toString("base64url");
	if (wake.length) raw.wake = wake;
	return validateConfig(raw, "peer-init");
}

/** Slash-normalised and lower-cased, so Windows (backslashes) and macOS/Windows (case-insensitive) paths compare equal. */
function normPath(p: string): string {
	return p.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
}

export function resolveProject(cfg: Config, cwd: string): string | undefined {
	const here = normPath(cwd);
	const leaf = here.slice(here.lastIndexOf("/") + 1);
	let byName: string | undefined;
	for (const [name, p] of Object.entries(cfg.projects)) {
		if (p.dir) {
			const dir = normPath(p.dir);
			if (here === dir || here.startsWith(`${dir}/`)) return name;
		}
		if (!byName && leaf === name.toLowerCase()) byName = name;
	}
	return byName;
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
	project: string;
	id: string;
	text: string;
}

export interface Listener {
	stop(): void;
}

/**
 * Listens on cfg.bind (or all interfaces) at the project's port. Throws if the port is taken
 * (another session of the same project). Every request is `POST /v1` with a body sealed under the
 * sender's key; anything that does not authenticate gets the same 401. `onMessage` may throw:
 * the sender then gets a 503 and retries; the id is not marked as seen.
 */
export function startListener(cfg: Config, project: string, onMessage: (m: Inbound) => void): Listener {
	const seen = new Set<string>();
	const keys = new Map(Object.entries(cfg.peers).map(([name, p]) => [name, Buffer.from(p.key, "base64url")]));
	const server = Bun.serve({
		hostname: cfg.bind ?? "0.0.0.0",
		port: cfg.projects[project].port,
		maxRequestBodySize: 64 * 1024,
		fetch: async req => {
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
			if (
				!key ||
				!msg ||
				msg.project !== project ||
				typeof msg.id !== "string" ||
				typeof msg.ts !== "number" ||
				Math.abs(Date.now() - msg.ts) > MAX_SKEW_MS
			) {
				return new Response("unauthorized", { status: 401 });
			}
			const id = msg.id;
			const reply = () => Response.json(seal(key, `res:${from}>${cfg.self}`, { ok: true, id }));
			if (msg.kind === "hello") return reply();
			if (msg.kind !== "msg" || typeof msg.text !== "string" || !msg.text) return new Response("bad request", { status: 400 });
			if (msg.text.length > MAX_TEXT) return new Response("too large", { status: 413 });
			if (seen.has(`${from}:${id}`)) return reply();
			try {
				onMessage({ from, project, id, text: msg.text });
			} catch {
				return new Response("session unavailable", { status: 503 });
			}
			seen.add(`${from}:${id}`);
			if (seen.size > 500) seen.delete(seen.values().next().value as string);
			return reply();
		},
	});
	return { stop: () => void server.stop(true) };
}

export type SendResult =
	| { kind: "delivered" }
	| { kind: "unreachable"; reason: string }
	| { kind: "rejected"; reason: string };

/**
 * Handshake (`hello`) then delivery (`msg`). Each reply must authenticate under the shared key and echo the
 * request id, so a forged "ok" is not taken for an ack. Retry-safe: the receiver dedupes by id.
 */
export async function sendOnce(
	cfg: Config,
	to: string,
	project: string,
	id: string,
	text: string,
	timeoutMs = 3000,
): Promise<SendResult> {
	const peer = cfg.peers[to];
	if (!peer) return { kind: "rejected", reason: `unknown peer ${to}` };
	const host = peer.host.includes(":") && !peer.host.startsWith("[") ? `[${peer.host}]` : peer.host;
	const url = `http://${host}:${peer.ports?.[project] ?? cfg.projects[project].port}/v1`;
	const key = Buffer.from(peer.key, "base64url");

	const call = async (kind: "hello" | "msg", callId: string, extra: object): Promise<SendResult | undefined> => {
		const sealed = seal(key, `req:${cfg.self}>${to}`, { kind, id: callId, project, ts: Date.now(), ...extra });
		const res = await fetch(url, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ from: cfg.self, ...sealed }),
			signal: AbortSignal.timeout(timeoutMs),
		});
		if (!res.ok) {
			const detail = (await res.text()).slice(0, 100);
			if (res.status >= 500) return { kind: "unreachable", reason: `${res.status} ${detail}` };
			const hint =
				res.status === 401
					? ` (does ${to} list you as "${cfg.self}" with the same key, and is its clock within 5 min of yours?)`
					: "";
			return { kind: "rejected", reason: `${res.status} ${detail}${hint}` };
		}
		const reply = open(key, `res:${cfg.self}>${to}`, await res.json().catch(() => undefined));
		return reply?.ok === true && reply.id === callId ? undefined : { kind: "rejected", reason: "reply failed authentication" };
	};

	try {
		return (await call("hello", randomUUID(), {})) ?? (await call("msg", id, { text })) ?? { kind: "delivered" };
	} catch (e) {
		return { kind: "unreachable", reason: e instanceof Error ? e.message : String(e) };
	}
}
