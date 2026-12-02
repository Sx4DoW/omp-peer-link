# omp-peer-link

Peer-to-peer messaging between [omp](https://github.com/can1357/oh-my-pi) sessions over a VPN (built for WireGuard), with no broker.
Each main session listens on the VPN address, on the port of its project. A colleague's session posts to it directly.
Runs on Linux, macOS and Windows.

- Agent tool `peer_send(to, text, project?)` and slash command `/peer <name> <text>`.
- Sender does a handshake (`GET /hello`), then delivers (`POST /msg`) and waits for the ack.
- Peer offline: the message is queued in the session and retried (5 s doubling to 60 s, for 30 min). You are told when it is delivered or dropped. The queue is in memory only.
- Retries are idempotent: the receiver dedupes by message id.
- Incoming text is injected as **untrusted input from another person**. By default (`nextTurn`) it lands in context and you get a notification; projects listed in `wake` start an agent turn (`aside` + `triggerTurn`).

## Install

```sh
git clone https://github.com/Sx4DoW/omp-peer-link
omp plugin link ./omp-peer-link
```

Then, inside omp, create the config (one command, same on every OS):

```
/peer-init self=ann bind=10.0.0.2 peer=bob@10.0.0.3 project=web:7501 project=api:7502:/path/to/api
```

It writes the config file and prints a generated token. Send that token to your peers over a private channel; they pass it back as `token=<token>` in their own `/peer-init`. Restart omp afterwards. `/peer-init` never overwrites an existing file.

Config file: `~/.agents/peer-link.json` (Windows: `%USERPROFILE%\.agents\peer-link.json`). Set `PEER_LINK_CONFIG` to use another path. `peer-link.example.json` shows the format; you can also write it by hand.

| Field | Meaning |
|---|---|
| `self` | Your name |
| `bind` | Your VPN IP. Wildcard addresses are refused |
| `token` | Shared secret, at least 16 chars. Same for everyone |
| `peers` | `name -> VPN IP` (or a list of IPs). The sender is identified by source IP, not by what it claims |
| `projects` | `project -> { port, dir? }`. Same ports for everyone. A session belongs to a project when its cwd's last folder equals the key, or when it lies under `dir`. Comparison ignores case and `\` vs `/` |
| `wake` | Projects where an incoming message starts an agent turn |

`/peer-init` words: `self=`, `bind=`, `token=` (optional), `peer=name@ip` and `project=name:port[:dir]` (repeatable), `wake=project` (repeatable). A `dir` with spaces cannot be passed that way; edit the JSON instead.

## Security

- A message reaches an agent that has shell and file access. Everyone in `peers` holding the token can write to your sessions: keep both lists small.
- Only the VPN interface listens; also restrict the ports (7501, …) in the firewall to the peers. On Windows, allow omp through the firewall for the VPN profile when asked.
- Traffic is plain HTTP inside the VPN. WireGuard provides the encryption.
- The config holds the token. On Linux and macOS it is created readable by you only; on Windows it inherits your profile's permissions.
- Subagents neither listen nor send.
- Two sessions of the same project on one machine cannot both listen; the second reports it.

## Tests

`bun test/core.test.ts` (or `bun run test`) exercises delivery, dedupe, auth, size limit, IP allowlist, retry semantics, port conflicts, Windows-style paths and `/peer-init` parsing, using only `127.0.0.1`. CI runs it on Linux, macOS and Windows.

## License

MIT, see `LICENSE`.
