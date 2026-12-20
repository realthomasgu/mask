# Mask

A proxy on the user's machine that swaps private values for realistic fakes before a prompt reaches a cloud model, then restores them in the reply.

## Start here

Read `PLAN.md` before any work. Section 0 gives the session protocol. Sections 1 to 8 hold settled decisions. Section 9 holds the phases and their gates.

## Rules that hold in each session

- Do one phase per session and stop at its gate. Report with real command output.
- Tick the phase boxes and add a progress-log entry in `PLAN.md` section 13 before you commit.
- Mask writes no real value to disk: no logs, no cache entries, no test snapshots. Fixtures hold synthetic data.
- Fail closed. A detector error, a parse error on a model route, or a verifier hit blocks the request.
- Change string values and nothing else in a request body. Forward headers and unknown fields untouched.
- Each invariant in `PLAN.md` section 4.5 needs a test before the code that relies on it merges.
- Ask Thomas before making the repo public or publishing a release.
- Resolve crate versions with `cargo add` at build time. Do not pin versions from memory.

## Commands

CI runs the last four on macOS and Linux. Run them before you push.

```
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check                      # needs `brew install cargo-deny`
```

```
cargo run -p maskd -- --version       # the package is `maskd`, the binary is `mask`
cargo run -p maskd -- run -- claude -p "Reply with exactly: ok"
cargo run -p maskd -- serve --port 6275
gh run watch                          # follow the CI run for the last push
```

Capture a session and turn it into a fixture. Raw taps hold real text and stay in `fixtures/raw/`, which git ignores.

```
mask run --tap fixtures/raw/NAME.jsonl -- claude -p "..."
python3 fixtures/scrub.py fixtures/raw/NAME.jsonl fixtures/claude-code/NAME.jsonl
```

Add a license to `deny.toml` when a new dependency needs one.
