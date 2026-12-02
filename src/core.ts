import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";

export interface ProjectConfig {
	port: number;
	/** Optional absolute dir; otherwise the project name must equal the cwd basename (case-insensitive). */
	dir?: string;
}

export interface Config {
	/** This person's name, as peers know them. */
	self: string;
	/** Address to listen on: the WireGuard IP of this machine, never 0.0.0.0. */
	bind: string;
	/** Shared secret sent as a Bearer token. */
	token: string;
	/** name -> source IP(s) as seen by the receiver. The sender is identified by this, not by what it claims. */
	peers: Record<string, string | string[]>;
	/** project -> listening port (same port on every machine) */
	projects: Record<string, ProjectConfig>;
	/** Projects where an incoming message wakes the agent; elsewhere it only lands in context for the next turn. */
	wake?: string[];
}

export const CONFIG_PATH = process.env.PEER_LINK_CONFIG ?? join(homedir(), ".agents", "peer-link.json");
export const MAX_TEXT = 16_000;

export async function loadConfig(path = CONFIG_PATH): Promise<Config> {
	return validateConfig(JSON.parse(await Bun.file(path).text()), path);
}

function validateConfig(raw: Partial<Config>, source: string): Config {
	const fail = (m: string): never => {
		throw new Error(`${source}: ${m}`);
	};
	if (!raw.self || typeof raw.self !== "string") fail("`self` missing");
	if (!raw.bind || typeof raw.bind !== "string") fail("`bind` missing");
	if (raw.bind === "0.0.0.0" || raw.bind === "::") fail("`bind` must be the VPN interface address, not a wildcard");
	if (!raw.token || typeof raw.token !== "string" || raw.token.length < 16) fail("`token` must be at least 16 chars");
	if (!raw.peers || typeof raw.peers !== "object") fail("`peers` missing");
	if (!raw.projects || typeof raw.projects !== "object") fail("`projects` missing");
	for (const [name, p] of Object.entries(raw.projects)) {
		if (!Number.isInteger(p?.port) || p.port < 1 || p.port > 65535) fail(`project ${name}: invalid port`);
	}
	return raw as Config;
}

/**
 * Builds a config from `key=value` words: self=, bind=, token= (generated if absent),
 * peer=name@ip (repeatable), project=name:port[:dir] (repeatable), wake=project (repeatable).
 */
export function buildConfig(words: string[]): Config {
	const raw: Config = { self: "", bind: "", token: "", peers: {}, projects: {} };
	const wake: string[] = [];
	for (const word of words) {
		const eq = word.indexOf("=");
		const key = word.slice(0, eq);
		const value = word.slice(eq + 1);
		if (eq < 1 || !value) throw new Error(`bad argument "${word}", expected key=value`);
		if (key === "self") raw.self = value;
		else if (key === "bind") raw.bind = value;
		else if (key === "token") raw.token = value;
		else if (key === "wake") wake.push(value);
		else if (key === "peer") {
			const at = value.indexOf("@");
			if (at < 1 || at === value.length - 1) throw new Error(`peer must be name@ip, got "${value}"`);
			raw.peers[value.slice(0, at)] = value.slice(at + 1);
		} else if (key === "project") {
			const m = value.match(/^([^:]+):(\d+)(?::(.+))?$/);
			if (!m) throw new Error(`project must be name:port[:dir], got "${value}"`);
			raw.projects[m[1]] = m[3] ? { port: Number(m[2]), dir: m[3] } : { port: Number(m[2]) };
		} else throw new Error(`unknown key "${key}"`);
	}
	raw.token ||= randomBytes(24).toString("hex");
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

function peerByIp(cfg: Config, ip: string): string | undefined {
	const addr = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
	for (const [name, v] of Object.entries(cfg.peers)) {
		if ((Array.isArray(v) ? v : [v]).includes(addr)) return name;
	}
	return undefined;
}

const digest = (s: string) => createHash("sha256").update(s).digest();

function tokenOk(cfg: Config, header: string | null): boolean {
	const given = header?.startsWith("Bearer ") ? header.slice(7) : "";
	return timingSafeEqual(digest(given), digest(cfg.token));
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
 * Listens on cfg.bind:<project port>. Throws if the port is taken (another session of the same project).
 * `onMessage` may throw: the sender then gets a 503 and retries; the id is not marked as seen.
 */
export function startListener(cfg: Config, project: string, onMessage: (m: Inbound) => void): Listener {
	const seen = new Set<string>();
	const server = Bun.serve({
		hostname: cfg.bind,
		port: cfg.projects[project].port,
		maxRequestBodySize: 64 * 1024,
		fetch: async (req, srv) => {
			const ip = srv.requestIP(req)?.address;
			const from = ip ? peerByIp(cfg, ip) : undefined;
			if (!from) return new Response("forbidden", { status: 403 });
			if (!tokenOk(cfg, req.headers.get("authorization"))) return new Response("unauthorized", { status: 401 });
			const { pathname } = new URL(req.url);
			if (req.method === "GET" && pathname === "/hello") return Response.json({ ok: true, self: cfg.self, project });
			if (req.method !== "POST" || pathname !== "/msg") return new Response("not found", { status: 404 });

			let body: { id?: unknown; project?: unknown; text?: unknown };
			try {
				body = await req.json();
			} catch {
				return new Response("bad json", { status: 400 });
			}
			if (typeof body.id !== "string" || typeof body.text !== "string" || !body.id || !body.text) {
				return new Response("bad request", { status: 400 });
			}
			if (body.text.length > MAX_TEXT) return new Response("too large", { status: 413 });
			if (seen.has(body.id)) return Response.json({ ok: true, duplicate: true });
			try {
				onMessage({ from, project, id: body.id, text: body.text });
			} catch {
				return new Response("session unavailable", { status: 503 });
			}
			seen.add(body.id);
			if (seen.size > 500) seen.delete(seen.values().next().value as string);
			return Response.json({ ok: true });
		},
	});
	return { stop: () => void server.stop(true) };
}

export type SendResult =
	| { kind: "delivered" }
	| { kind: "unreachable"; reason: string }
	| { kind: "rejected"; reason: string };

/** Handshake (GET /hello) then delivery (POST /msg). Retry-safe: the receiver dedupes by id. */
export async function sendOnce(
	cfg: Config,
	to: string,
	project: string,
	id: string,
	text: string,
	timeoutMs = 3000,
): Promise<SendResult> {
	const entry = cfg.peers[to];
	const host = Array.isArray(entry) ? entry[0] : entry;
	if (!host) return { kind: "rejected", reason: `unknown peer ${to}` };
	const base = `http://${host.includes(":") ? `[${host}]` : host}:${cfg.projects[project].port}`;
	const headers = { authorization: `Bearer ${cfg.token}` };
	const classify = async (res: Response): Promise<SendResult | undefined> => {
		if (res.ok) return undefined;
		const reason = `${res.status} ${(await res.text()).slice(0, 100)}`;
		return res.status >= 500 ? { kind: "unreachable", reason } : { kind: "rejected", reason };
	};
	try {
		const hello = await fetch(`${base}/hello`, { headers, signal: AbortSignal.timeout(timeoutMs) });
		const helloErr = await classify(hello);
		if (helloErr) return helloErr;
		const res = await fetch(`${base}/msg`, {
			method: "POST",
			headers: { ...headers, "content-type": "application/json" },
			body: JSON.stringify({ id, project, text }),
			signal: AbortSignal.timeout(timeoutMs),
		});
		return (await classify(res)) ?? { kind: "delivered" };
	} catch (e) {
		return { kind: "unreachable", reason: e instanceof Error ? e.message : String(e) };
	}
}
