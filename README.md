# omp-peer-link

Peer-to-peer messaging between [omp](https://github.com/can1357/oh-my-pi) sessions over any network: same LAN, the internet, a tunnel or an overlay. No broker, no server.
A session opts in with `/peer-on`; colleagues can then list your active sessions and message the right one. Nobody has to agree on folder or project names.
Runs on Linux, macOS and Windows.

- Agent tool `peer_send(to, text, session?)` and slash commands `/peer`, `/peer-on`, `/peer-off`, `/peer-list`, `/peer-wake`, `/peer-sandbox`, `/peer-trust`, `/peer-init`.
- Peer offline (or no session listening yet): the message is queued in the session and retried (5 s doubling to 60 s, for 30 min). You are told when it is delivered or dropped. The queue is in memory only.
- Retries are idempotent: the receiver dedupes by message id.
- Incoming text is injected as **untrusted input from another person**, and the [sandbox](#sandbox) gates what the agent may do after it. By default (`nextTurn`) it lands in context and you get a notification; `/peer-wake on` makes it start an agent turn (`aside` + `triggerTurn`). The message says which session sent it, so the agent can reply to the right one.

## How sessions find each other

- A session listens only after **`/peer-on [alias]`** (or on start, with `autostart`). The alias defaults to the session's name, else the last folder of its cwd; pass one to override it. `/peer-off` stops.
- A listening session takes the first free port of the shared range (default 7500-7519). No port is tied to a project.
- **`/peer-list [name]`** probes each peer's range and shows this session's state plus every session they run, e.g. `michele: alfatex (port 7500), deploy-fix (port 7502)`. Only holders of the key can see session names.
- **`/peer michele:alfatex text`** sends to a session by alias (or by port: `michele:7502`). Without `:session`, it goes to the peer's session named like yours, or to their only one. If there are several and none matches, you get the list instead of a guess.
- Two sessions with the same alias on one machine: address one by port.

## Reachability

The sender connects straight to the receiver's `host` and a port in its range, so the receiver must be reachable from the sender: same LAN, a public address, or ports forwarded to the machine. Messages flow only toward a reachable side; for two-way chat both sides must be reachable. There is no NAT traversal and no relay. If a peer is reached through port forwarding on other ports, set `range` on that peer.

## Install

```sh
git clone https://github.com/Sx4DoW/omp-peer-link
omp plugin link ./omp-peer-link
```

Then, inside omp, create the config (one command, same on every OS):

```
/peer-init self=ann peer=bob@bob.example.org
```

It writes the config and prints one key per peer. Give each peer **their** key over a private channel. They run the same command with the key you gave them, naming you exactly as you named yourself:

```
/peer-init self=bob peer=ann@ann.example.org key:ann=<key>
```

Restart omp, then run `/peer-on` in the sessions you want reachable. `/peer-init` never overwrites an existing file.

Config file: `~/.agents/peer-link.json` (Windows: `%USERPROFILE%\.agents\peer-link.json`). Set `PEER_LINK_CONFIG` to use another path. `peer-link.example.json` shows the format; you can also write it by hand.

| Field | Meaning |
|---|---|
| `self` | Your name. Each peer must list you under exactly this name |
| `peers` | `name -> { host, key, range? }`. `host` is a name or IP; `key` is 32 random bytes in base64url, shared with that peer only (`openssl rand -base64 32 \| tr '+/' '-_' \| tr -d '='`); `range` overrides the port range for that peer |
| `range` | `[low, high]`: ports sessions take and peers are probed on. Default `[7500, 7519]`, at most 256 wide. Allow these in the firewall |
| `bind` | Address to listen on. Omit to listen on all interfaces |
| `autostart` | `true`: every session listens as it starts. Default `false`: opt in with `/peer-on` |
| `wake` | `true`: incoming messages start an agent turn by default. Default `false`; per session, `/peer-wake on\|off` |
| `sandbox` | `"ask"` (default): tools that are not read-only local ones need your approval while untrusted peer input is pending. `"block"`: they are refused. `"off"`: no gate. Per session: `/peer-sandbox` |
| `sticky` | `true`: the gate ends only with `/peer-trust`, not with your next message. Default `false` |

`/peer-init` words: `self=`, `peer=name@host` (repeatable), `key:<peer>=<key>` (the key you already share with that peer; generated if absent), `range=low-high`, `bind=`, `autostart=true`, `wake=true`, `sandbox=ask|block|off`, `sticky=true`.

## Sandbox

Anyone holding a peer key can put text in front of an agent that has your shell and files. The sandbox is a gate on that agent's tool calls, not isolation of the machine.

**When it is on.** From the moment a message arrives, the session holds untrusted input. While it does, the agent may run only read-only local tools (`read` of local paths and internal `local://`-style references, `grep`, `glob`, `find`, `todo`, `wait`) unasked. Everything else is **asked about**: you see the tool and its exact arguments, the sender, and can allow or decline. This includes `bash`, `edit`, `write`, `eval`, `ask`, web search, `peer_send` (so you see what leaves your machine), MCP tools, any tool it does not know, and any `read` that is not a plain local read (URLs, `ssh://`, `pr://`, UNC paths, database queries, PDF/video/binary selectors). A declined call is refused and the agent is told why. With no UI (print or headless RPC) calls are refused instead of asked. Subagents are refused too, unless you approved the `task` that spawns them.

**When it ends.** Your next message ends it, but only once a model turn has run since the peer's message arrived. That turn is where the agent is told to report the message to you, so a prompt you typed before seeing it cannot run with the gate already off. `/peer-trust` ends it at once. A new message, `/clear` or switching session starts or resets it. With `sticky`, only `/peer-trust` ends it. The status line shows `untrusted input from <name>: tools gated` while it lasts.

**Controls.** `sandbox` in the config, `/peer-sandbox ask|block|off` per session (`block` refuses without asking; `off` disables the gate), `sticky`, `/peer-trust`. With `/peer-wake on` the message starts a turn by itself, which is exactly when you are not looking: the gate is what stands between the message and your shell.

**What it does not do.**
- Allowing a call runs it with your full permissions. Read the dialog; if it shows something you did not ask for, decline.
- Once the gate ends, the peer's message may still be in the agent's context, and the agent may still act on it with your authority. A message that was already in context when you resumed a session, or that you read and then kept working after, is not tracked.
- It cannot stop the agent from telling you something false in plain text. It gates actions, not words.
- Calls nested in a call you approved (code in `eval`, commands in `bash`) run without asking again, because what you approved was the outer call.
- Clones made with `/tan` carry the conversation into a subagent that this extension cannot see.
- It does not sandbox the process: no filesystem or network isolation. For that, run omp in a container or VM.

## Security model

Authentication and encryption are in the protocol, so the network does not need to be trusted.

- Each pair of peers shares its own 256-bit key. Every request and every reply is sealed with AES-256-GCM under that key. Only the holder of the key can write to you or list your sessions; a peer is identified by which key decrypts, not by its IP address, so NAT, dynamic IPs and proxies do not matter.
- The ciphertext is bound to its direction, so a captured request cannot be bounced back at its sender, and replies are not accepted as requests. Requests carry a timestamp and are refused outside ±5 minutes (keep clocks roughly in sync) and the receiver dedupes ids.
- The sender accepts an ack only if it authenticates under the shared key and echoes the request id, so a man in the middle cannot fake delivery.
- A message names the session it is for. If the port was taken over by another session since you looked, it is refused (409) and retried against a fresh listing.
- Not hidden from someone watching the network: that two hosts talk, when, how often and how large the messages are. Content and session names are encrypted. Anything that does not authenticate gets the same `401`.
- Not protected by the transport: a peer you gave a key to. Their messages reach an agent that has shell and file access, and a leaked key lets someone write to your listening sessions as that peer. Use one key per peer, keep the list short, listen only in sessions that need it, and rotate a key by editing both configs. What the agent may do with such a message is what the [sandbox](#sandbox) controls.
- No rate limiting: an open port can be hammered, though unauthenticated requests are cheap to reject. Restrict the range in your firewall to known addresses when you can. On Windows, allow omp through the firewall when asked.
- Plain HTTP carries the sealed bodies. Put it behind your own TLS proxy only if you also need to hide metadata.
- The config holds the keys. On Linux and macOS it is created readable by you only; on Windows it inherits your profile's permissions.
- Subagents neither listen nor send.
- Text a remote party controls is kept out of what the agent reads: error bodies are never echoed, redirects are not followed, session names are reduced to plain characters, and escape and invisible characters are stripped from messages.

## Tests

`bun run test` runs two scripts, using only `127.0.0.1`:
- `test/core.test.ts`: discovery and addressing (by alias, by port, ambiguity, defaults), delivery, dedupe, authentication, replay and reflection, tampering, forged replies, the size limit, retry semantics, port ranges, `/peer-init` parsing, and that error bodies, redirects and reported session names from the other side never reach the agent.
- `test/sandbox.test.ts`: which tool calls are read-only (including URL, UNC, selector and query spellings), what the confirmation dialog can and cannot show, and the gate itself driven through a fake host: arming before delivery, asking, declining, nesting, subagents, ending, `sticky`, and a message arriving mid-review.

CI runs both on Linux, macOS and Windows.

## Upgrading

**From 0.4.** Nothing to change in the config. New behavior: after an incoming message the session runs the [sandbox](#sandbox) by default (`sandbox: "ask"`). Set `sandbox: "off"` for the old behavior. Both sides may upgrade independently.

**From 0.3.** Sessions no longer map to fixed project ports. Remove `projects` (and `dir`) from the config and `project=` from `/peer-init`; `wake` is now `true`/`false` instead of a list of projects. Run `/peer-on` where you used to rely on matching folder names, or set `autostart`. Both sides must upgrade together.

## License

MIT, see `LICENSE`.
