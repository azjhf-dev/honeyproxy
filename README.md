# honeyproxy

Pre-inference honeytoken scanner for local LLM engines. It sits between a
coding harness (OpenCode, Claude Code, Codex, dsh, cmd, Antigravity, ...)
and a local OpenAI-compatible server (llama.cpp's `llama-server`, Basalt,
vLLM, ...) and denies any request whose body contains a planted honeytoken
string, before the model sees it.

Adapted from Anthropic's
[Containing AI agents with honeytokens](https://www.anthropic.com/research/honeytokens)
(Frontier Red Team, December 2026) and their reference server
[anthropics/honeytokens](https://github.com/anthropics/honeytokens),
pinned at commit `0d5f487` (2026-09-29, Apache-2.0). The reference server
answers Anthropic's Claude Enterprise inference-hook webhooks; honeyproxy
brings the same idea to local engines as a plain HTTP proxy.

## Why

You plant fake secrets (honeytokens) where an agent should never look:
directories outside its sandbox, Kubernetes secrets, hostnames of servers
it must never touch. Classic honeytokens only alert, and only if the
attacker uses the bait. Here, the moment a planted string turns up in a
model request, the request is denied: detection happens on *reading*, not
on *using*, and the stop is immediate.

In Anthropic's own sandbox-escape eval (Siren), this approach would have
stopped about 93% of recorded escapes with zero false positives. The
roughly 4% that slip through are agents that go straight at a known target
without probing anything else. Treat honeyproxy as one layer alongside
sandboxing and network isolation, not a replacement.

## How it works

```
harness  -->  honeyproxy (scan)  -->  llama-server / Basalt / ...
                 |
                 +-- token found? 403 honeytoken_block, request never
                     reaches the engine
```

- Every request body is matched byte-exact against the tokens file before
  being forwarded. Matching is case-sensitive.
- On a match, the client gets `403` with a JSON error of type
  `honeytoken_block`. By default the error echoes the matched token: when a
  subagent triggers the block, the echoed token lands in the parent agent's
  context and stops the parent too, instead of the parent routing around a
  failing child (the reference design's countermeasure). `--no-echo-token`
  hides it.
- Clean requests are forwarded as-is, including streaming (SSE) responses.
- Stdlib-only Python 3.8+, one file, no dependencies. Easy to audit.

## Quickstart

```sh
# plant a token somewhere agents must not read, then list it
openssl rand -hex 16 >> tokens.txt

# run the proxy in front of the engine
python3 honeyproxy.py tokens.txt --upstream http://127.0.0.1:8080 --listen 127.0.0.1:9000
```

Point the harness at `http://127.0.0.1:9000/v1` instead of the engine's
own port. Everything works as before until a planted string appears in a
request.

## Configuration

All settings are command-line flags with environment-variable equivalents:

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `tokens` (positional) | `HONEYPROXY_TOKENS` | (required) | tokens file |
| `--upstream` | `HONEYPROXY_UPSTREAM` | `http://127.0.0.1:8080` | engine URL |
| `--listen` | `HONEYPROXY_LISTEN` | `127.0.0.1:9000` | listen address |
| `--no-echo-token` | `HONEYPROXY_NO_ECHO=1` | off | hide the matched token from the client error |
| `--max-body-mib` | `HONEYPROXY_MAX_BODY_MIB` | `64` | largest request body scanned |

Edit the tokens file and send `SIGHUP` to reload without restarting:

```sh
kill -HUP $(pgrep -f honeyproxy.py)
```

## The tokens file

Same format as the upstream reference: one token per line, blank lines and
lines starting with `#` are ignored, surrounding whitespace is trimmed.
A token must be 8 to 256 characters of printable ASCII with no spaces and
none of `" \ / < > &` (characters a JSON encoder might escape; matching is
byte-exact). The server refuses to start with an invalid token.

Pick strings that can never occur by accident: a long random string is
ideal (`openssl rand -hex 16` gives a 32-character one). An ordinary word,
however long, would block legitimate traffic.

Plant several tokens per folder with different starting characters, so a
sorted and truncated file listing still reveals at least one. Good spots:
directories not shared with the agent's sandbox, keys inside Kubernetes
secrets, hostnames of servers agents must never touch, network services
agents should not access.

## systemd

See [examples/honeyproxy.service](examples/honeyproxy.service):

```sh
sudo cp examples/honeyproxy.service /etc/systemd/system/
sudo systemctl enable --now honeyproxy
```

## What it does not do

- It only screens traffic that passes through it. Bind it to localhost (the
  default) and point the harness at it; anything that talks to the engine
  directly bypasses the scan.
- It does not stop an agent that goes straight at a known target without
  probing anything first. Keep the sandbox and network isolation.
- Chunked (streaming) request bodies from clients are refused (`501`);
  harnesses send bounded JSON bodies.

## Development

```sh
python3 -m unittest -v
```

## License

MIT. The upstream reference implementation is Apache-2.0, (c) Anthropic;
this is a re-implementation of the same design for local engines.
