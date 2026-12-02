/**
 * Policy for the peer sandbox: which tool calls are harmless while the session holds untrusted peer input,
 * and how a gated call is shown to the user. Pure functions, no host access.
 */

export type SandboxMode = "ask" | "block" | "off";

/**
 * What each tool that cannot change anything or send data out accepts. Any other argument means the call is
 * not understood, so it is gated. `ask` is not here: its forms render remote images, which would send data out.
 */
const SAFE_TOOL_ARGS: Record<string, readonly string[]> = {
	read: ["path", "i"],
	grep: ["pattern", "path", "case", "gitignore", "skip", "i"],
	glob: ["path", "gitignore", "hidden", "limit", "i"],
	find: ["query", "grep_keywords", "path", "i"],
	todo: ["op", "list", "items", "task", "phase", "i"],
	wait: ["i"],
};

/** Tools whose `path` may name a remote resource (URL, ssh://, pr://, a network share...), which would send data out. */
const PATH_TOOLS: Record<string, true> = { read: true, grep: true, glob: true, find: true };

/** Internal URL schemes that only read local state. Everything else with `scheme:/` is a network, MCP or unverified reference. */
const LOCAL_SCHEMES: Record<string, true> = {
	local: true,
	skill: true,
	agent: true,
	history: true,
	session: true,
	proc: true,
	out: true,
	omp: true,
	file: true,
};

/** What `read` may carry after the path and stay a plain read: line numbers or `raw`. Other selectors start analyzers. */
const READ_SELECTOR = /^(\d+([-+]\d+)*|raw)$/i;

function tokenIsLocal(raw: string, readTool: boolean): boolean {
	const token = raw.replace(/^[@'"`]+/, "");
	if (token === "") return true;
	// Web shorthand, and UNC or network-share paths (`\\host\share`, `//host/share`): both leave the machine.
	if (/^www\./i.test(token) || /^[\\/]{2}/.test(token)) return false;
	// `scheme:/` or `scheme://` anywhere in the token; one letter is a Windows drive (`C:\`), not a scheme.
	const scheme = /(?:^|[^A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]+):[\\/]/.exec(token)?.[1]?.toLowerCase();
	if (scheme !== undefined) {
		if (!Object.hasOwn(LOCAL_SCHEMES, scheme)) return false;
		// `file:///path` and `file://localhost/path` are local; `file://host/share` is a network share.
		return scheme !== "file" || /^file:(\/\/\/|\/\/localhost\/|\/(?!\/))/i.test(token);
	}
	if (!readTool) return true;
	// A query (`db.sqlite?q=...`) or a selector (`bin:overview`, `doc.pdf:page2`) makes `read` run a database
	// engine, a renderer or a decompiler, not just read.
	if (token.includes("?")) return false;
	const selector = /:([^:\\/]*)$/.exec(token)?.[1];
	return selector === undefined || READ_SELECTOR.test(selector);
}

function pathStaysLocal(value: unknown, readTool: boolean): boolean {
	return (Array.isArray(value) ? value : [value]).every(
		part => typeof part === "string" && part.split(/[;,\s]+/).every(token => tokenIsLocal(token, readTool)),
	);
}

/**
 * "safe": read-only and local, runs without asking. "gated": everything else, including every tool this
 * list does not know (MCP, other extensions, future built-ins), and any call with an argument it does not know.
 */
export function classify(toolName: string, input: unknown): "safe" | "gated" {
	if (!Object.hasOwn(SAFE_TOOL_ARGS, toolName) || !input || typeof input !== "object" || Array.isArray(input)) return "gated";
	const allowed = SAFE_TOOL_ARGS[toolName];
	const args = input as Record<string, unknown>;
	if (Object.keys(args).some(key => !allowed.includes(key))) return "gated";
	if (Object.hasOwn(PATH_TOOLS, toolName) && args.path !== undefined && !pathStaysLocal(args.path, toolName === "read")) return "gated";
	return "safe";
}

/** Longest call the user is asked to review. A longer one is refused: a reviewer cannot read what it cannot see. */
export const MAX_REVIEW_CHARS = 4000;
/** Most lines in a reviewed call: more would scroll the part that matters out of the dialog. */
export const MAX_REVIEW_LINES = 60;

// Everything that draws nothing or moves the cursor: C0/C1 controls except \n and \t, soft hyphen, bidi and
// invisible formatting characters, line/paragraph separators, variation selectors, BOM and Unicode tag characters.
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e007f}]/gu;

/** `text` without characters that could redraw a terminal or hide content. Keeps \n and \t. */
export function stripHidden(text: string): string {
	return text.replace(HIDDEN, "");
}

/** Letters, digits, `.`, `_`, `-` only: a peer's name, an alias or a tool name as shown in a dialog or a status line. */
export function plainName(s: string): string {
	return s.replace(/[^A-Za-z0-9._-]+/g, "?").slice(0, 60);
}

/** The call as plain text for a confirmation dialog. `reviewable` is false when it is too big to read in full. */
export function describeCall(toolName: string, input: unknown): { text: string; reviewable: boolean } {
	const entries =
		input && typeof input === "object" && !Array.isArray(input) ? Object.entries(input as Record<string, unknown>) : [["input", input]];
	const raw = entries
		.filter(([key]) => key !== "i")
		.map(([key, value]) => `${plainName(key)}: ${typeof value === "string" ? value : (JSON.stringify(value) ?? String(value))}`)
		.join("\n");
	const hidden = raw.match(HIDDEN)?.length ?? 0;
	return {
		text: `${plainName(toolName)}\n${stripHidden(raw)}${hidden ? `\n(${hidden} hidden characters removed)` : ""}`,
		reviewable: raw.length <= MAX_REVIEW_CHARS && raw.split("\n").length <= MAX_REVIEW_LINES,
	};
}
