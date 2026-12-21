# mask

Local proxy that swaps private values for realistic fakes before a prompt reaches a cloud model, then puts the real ones back in the reply.

Work in progress. Claude Code runs through it today. Values go out as fakes and come back real in replies, in files the agent writes and in commands it runs. OpenAI routes mask requests too, but streamed replies there still show the fakes.

## build

```
cargo build --release
```

The binary lands at `target/release/mask`. macOS and Linux.

## use

```
mask check .env          # list what it finds
mask redact notes.txt    # print the file with fakes
mask run claude          # run a tool through the proxy
```

## what it catches

API keys, tokens, passwords in config, private keys, JWTs, emails, phone numbers, cards, SSNs, IBANs, public IPs and home dir usernames.

Fakes keep the shape of the real thing. An AWS key keeps its `AKIA` prefix and a fake card passes Luhn.

It misses names in plain prose for now.

Nothing real goes to disk. Fakes come from a key at `~/.config/mask/key`.

## license

Apache-2.0
