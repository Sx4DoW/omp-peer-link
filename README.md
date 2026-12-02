# omp-peer-link

Peer-to-peer messaging between [omp](https://github.com/can1357/oh-my-pi) sessions over any network: same LAN, the internet, a tunnel or an overlay. No broker, no server.
Each main session listens on the port of its project. A colleague's session posts to it directly.
Runs on Linux, macOS and Windows.

- Agent tool `peer_send(to, text, project?)` and slash command `/peer <name> <text>`.
- Sender does a handshake, then delivers and waits for an authenticated ack.
- Peer offline: the message is queued in the session and retried (5 s doubling to 60 s, for 30 min). You are told when it is delivered or dropped. The queue is in memory only.
- Retries are idempotent: the receiver dedupes by message id.
- Incoming text is injected as **untrusted input from another person**. By default (`nextTurn`) it lands in context and you get a notification; projects listed in `wake` start an agent turn (`aside` + `triggerTurn`).

## Reachability

The sender connects straight to the receiver's `host:port`, so the receiver must be reachable from the sender: same LAN, a public address, or a port forwarded to the machine. Messages flow only toward a reachable side; for two-way chat both sides must be reachable. There is no NAT traversal and no relay. If one side cannot accept connections, put both on a network overlay, or forward a port and set `ports` for that peer.

## Install

```sh
git clone https://github.com/Sx4DoW/omp-peer-link
omp plugin link ./omp-peer-link
```

Then, inside omp, create the config (one command, same on every OS):

```
/peer-init self=ann peer=bob@bob.example.org project=web:7501 project=api:7502:/path/to/api
```

It writes the config and prints one key per peer. Give each peer **their** key over a private channel. They run the same command with the key you gave them, naming you exactly as you named yourself:

```
/peer-init self=bob peer=ann@ann.example.org key:ann=<key> project=web:7501 project=api:7502
```

Restart omp afterwards. `/peer-init` never overwrites an existing file.

Config file: `~/.agents/peer-link.json` (Windows: `%USERPROFILE%\.agents\peer-link.json`). Set `PEER_LINK_CONFIG` to use another path. `peer-link.example.json` shows the format; you can also write it by hand.

| Field | Meaning |
|---|---|
| `self` | Your name. Each peer must list you under exactly this name |
| `bind` | Address to listen on. Omit to listen on all interfaces |
| `peers` | `name -> { host, key, ports? }`. `host` is a name or IP; `key` is 32 random bytes in base64url, shared with that peer only (`openssl rand -base64 32 \| tr '+/' '-_' \| tr -d '='`); `ports` overrides a project's port for that peer |
| `projects` | `project -> { port, dir? }`. A session belongs to a project when its cwd's last folder equals the key, or when it lies under `dir`. Comparison ignores case and `\` vs `/` |
| `wake` | Projects where an incoming message starts an agent turn |

`/peer-init` words: `self=`, `peer=name@host` and `project=name:port[:dir]` (repeatable), `key:<peer>=<key>` (the key you already share with that peer; generated if absent), `bind=`, `wake=project` (repeatable). A `dir` with spaces cannot be passed that way; edit the JSON instead.

## Security model

Authentication and encryption are in the protocol, so the network does not need to be trusted.

- Each pair of peers shares its own 256-bit key. Every request and every reply is sealed with AES-256-GCM under that key. Only the holder of the key can write to you; a peer is identified by which key decrypts, not by its IP address, so NAT, dynamic IPs and proxies do not matter.
- The ciphertext is bound to its direction, so a captured request cannot be bounced back at its sender, and replies are not accepted as requests. Requests carry a timestamp and are refused outside ±5 minutes (keep clocks roughly in sync) and the receiver dedupes ids.
- The sender accepts an ack only if it authenticates under the shared key and echoes the request id, so a man in the middle cannot fake delivery.
- Not hidden from someone watching the network: that two hosts talk, when, how often and how large the messages are. Content and project name are encrypted. Anything that does not authenticate gets the same `401`.
- Not protected: a peer you gave a key to. Their messages reach an agent that has shell and file access, and a leaked key lets someone write to your sessions as that peer. Use one key per peer, keep the list short, and rotate a key by editing both configs. Incoming text is marked as untrusted input, but that is a prompt-level guard, not a sandbox.
- No rate limiting: an open port can be hammered, though unauthenticated requests are cheap to reject. Restrict the port in your firewall to known addresses when you can. On Windows, allow omp through the firewall when asked.
- Plain HTTP carries the sealed bodies. Put it behind your own TLS proxy only if you also need to hide metadata.
- The config holds the keys. On Linux and macOS it is created readable by you only; on Windows it inherits your profile's permissions.
- Subagents neither listen nor send.
- Two sessions of the same project on one machine cannot both listen; the second reports it.

## Tests

`bun test/core.test.ts` (or `bun run test`) exercises delivery, dedupe, authentication, replay and reflection, tampering, forged acks, the size limit, retry semantics, port overrides and conflicts, Windows-style paths and `/peer-init` parsing, using only `127.0.0.1`. CI runs it on Linux, macOS and Windows.

## Upgrading from 0.2

The config format changed: the shared `token` and IP allowlist are gone, replaced by per-peer keys. `peers` entries become `{ "host": ..., "key": ... }`; see `peer-link.example.json`. Both sides must upgrade together.

## License

MIT, see `LICENSE`.
