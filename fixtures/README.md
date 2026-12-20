# Fixtures

Captured API traffic for replay tests. Each file holds synthetic data.

## Layout

```
claude-code/print-ok.jsonl    claude -p, one text reply
claude-code/tool-call.jsonl   claude -p, one Read tool call, two turns
claude-code/thinking.jsonl    claude -p --effort high, one thinking block with a signature
claude-code/streamed.jsonl    claude -p --output-format stream-json --include-partial-messages
raw/                          unscrubbed taps, ignored by git
scrub.py                      turns a raw tap into a fixture
```

Claude Code 2.1.353 on an OAuth login produced the four captures on 2026-12-21. Each Messages request in them sets `stream: true`.

## Format

One JSON object per line, as `mask run --tap` writes it. A request line and its response line share a `seq`.

| Key | Meaning |
|---|---|
| `kind` | `request` or `response` |
| `method`, `url`, `route` | Request lines. `url` is the upstream URL. `route` is the Mask prefix that matched. |
| `status`, `complete` | Response lines. `complete` is false if the client hung up before the stream ended. |
| `headers` | `[name, value]` pairs in wire order. The tap writes credential headers as `<redacted>`. |
| `body` | A JSON body, parsed, with key order kept. |
| `body_text` | Any other UTF-8 body. SSE streams land here byte for byte, padding included. |
| `body_base64` | A binary body. |

## What scrub.py changed

- The system prompt, the mid-conversation system message, `<system-reminder>` blocks, tool descriptions, and auto mode rules became `[scrubbed: N chars of ...]`. Tool names and input schemas keep their shape.
- Message, tool-use, request, workspace, session, and device ids became numbered stand-ins. One id maps to one stand-in across a file, so a `tool_result` still points at its `tool_use`.
- Thinking signatures became filler of the same length. The API rejects them, so replay these files against the spy upstream and nowhere else.
- The home directory became `/Users/alex`.
- The bootstrap reply became a stub.

## Add a capture

```
mask run --tap fixtures/raw/NAME.jsonl -- claude -p "..."
python3 fixtures/scrub.py fixtures/raw/NAME.jsonl fixtures/claude-code/NAME.jsonl
```

Run the capture from a directory that holds synthetic files. `scrub.py` refuses to write if it finds your username, hostname, git identity, an email address, or a token in its output. Read the result yourself before you commit it.
