# omp-peer-link

Peer-to-peer messaging between [omp](https://github.com/can1357/oh-my-pi) sessions over a VPN (built for WireGuard), with no broker.
Each main session listens on the VPN address, on the port of its project. A colleague's session posts to it directly.

- Agent tool `peer_send(to, text, project?)` and slash command `/peer <name> <text>`.
- Sender does a handshake (`GET /hello`), then delivers (`POST /msg`) and waits for the ack.
- Peer offline: the message is queued in the session and retried (5 s doubling to 60 s, for 30 min). You are told when it is delivered or dropped. The queue is in memory only.
- Retries are idempotent: the receiver dedupes by message id.
- Incoming text is injected as **untrusted input from another person**. By default (`nextTurn`) it lands in context and you get a notification; projects listed in `wake` start an agent turn (`aside` + `triggerTurn`).

## Install

```sh
git clone <repo-url> ~/projects/omp-peer-link
~/projects/omp-peer-link/install.sh   # symlinks into ~/.omp/agent/extensions and seeds ~/.agents/peer-link.json
```

Edit `~/.agents/peer-link.json` (see `peer-link.example.json`), then restart omp.

| Field | Meaning |
|---|---|
| `self` | Your name |
| `bind` | Your VPN IP. Wildcard addresses are refused |
| `token` | Shared secret (the example value is rejected until replaced), at least 16 chars: `openssl rand -hex 24`. Same for everyone |
| `peers` | `name -> VPN IP` (or a list of IPs). The sender is identified by source IP, not by what it claims |
| `projects` | `project -> { port, dir? }`. Same ports for everyone. A session belongs to a project when its cwd basename equals the key (case-insensitive) or lies under `dir` |
| `wake` | Projects where an incoming message starts an agent turn |

Set `PEER_LINK_CONFIG` to use another config path.

## Security

- A message reaches an agent that has shell and file access. Everyone in `peers` holding the token can write to your sessions: keep both lists small.
- Only the VPN interface listens; also restrict the ports (7501, …) in the firewall to the peers.
- Traffic is plain HTTP inside the VPN. WireGuard provides the encryption.
- Subagents neither listen nor send.
- Two sessions of the same project on one machine cannot both listen; the second reports it.

## Tests

`bun test/core.test.ts` exercises delivery, dedupe, auth, size limit, IP allowlist, retry semantics and port conflicts on loopback (127.0.0.x).

## License

MIT, see `LICENSE`.
