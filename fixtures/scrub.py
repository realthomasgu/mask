#!/usr/bin/env python3
"""Turn a raw `mask run --tap` capture into a fixture that is safe to commit.

Usage: python3 fixtures/scrub.py fixtures/raw/NAME.jsonl fixtures/claude-code/NAME.jsonl

A raw capture holds this machine's username, account ids, session ids, the
client's full system prompt, and encrypted thinking signatures. The script
swaps each of those for a synthetic stand-in and keeps the structure: every
key, every block, every SSE event, and every byte of padding inside an event.
Ids stay consistent across the lines of one file, so a `tool_result` still
points at its `tool_use`.

The script exits non-zero if a value from the deny list survives. Read the
output by eye as well before you commit it.
"""

import getpass
import json
import os
import re
import socket
import subprocess
import sys

STAND_IN = "[scrubbed: {n} chars of {what}]"
FAKE_HOME = "/Users/alex"
FAKE_USER = "alex"

# Header values that identify an account, a session, or a request.
HEADER_STAND_INS = {
    "cf-ray": "0000000000000000-SYN",
    "traceresponse": "00-00000000000000000000000000000000-0000000000000000-01",
    "server-timing": "x-originResponse;dur=0",
    "date": "Mon, 21 Dec 2026 00:00:00 GMT",
    "anthropic-organization-id": "00000000-0000-4000-8000-0000000000ff",
}

ID_PATTERNS = [
    # (regex, prefix of the stand-in)
    (re.compile(r"\bmsg_[0-9A-Za-z]{16,}"), "msg_synthetic"),
    (re.compile(r"\btoolu_[0-9A-Za-z]{16,}"), "toolu_synthetic"),
    (re.compile(r"\breq_[0-9A-Za-z]{16,}"), "req_synthetic"),
    (re.compile(r"\bwrkspc_[0-9A-Za-z]{16,}"), "wrkspc_synthetic"),
]
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
SIGNATURE_IN_SSE = re.compile(r'("signature":")([A-Za-z0-9+/=]+)(")')
RATELIMIT_RESET = re.compile(r"^anthropic-ratelimit-.*-reset$")


def local_identity():
    """Values from this machine that must not reach a fixture."""
    values = {getpass.getuser(), socket.gethostname(), socket.gethostname().split(".")[0]}
    for key in ("user.name", "user.email"):
        try:
            out = subprocess.run(
                ["git", "config", "--global", key], capture_output=True, text=True, check=False
            ).stdout.strip()
        except OSError:
            out = ""
        if out:
            values.add(out)
            values.update(part for part in re.split(r"[\s@]+", out) if len(part) >= 4)
    return {v for v in values if len(v) >= 3}


class Scrubber:
    def __init__(self):
        self.ids = {}
        self.home = os.path.expanduser("~")
        self.user = getpass.getuser()

    def stable(self, real, prefix):
        if real not in self.ids:
            self.ids[real] = f"{prefix}{len(self.ids) + 1:04d}"
        return self.ids[real]

    def uuid(self, match):
        real = match.group(0)
        if real not in self.ids:
            self.ids[real] = f"00000000-0000-4000-8000-{len(self.ids) + 1:012d}"
        return self.ids[real]

    def text(self, value):
        """Scrubs ids and local paths inside any string."""
        for pattern, prefix in ID_PATTERNS:
            value = pattern.sub(lambda m, p=prefix: self.stable(m.group(0), p), value)
        value = UUID.sub(self.uuid, value)
        value = HEX64.sub(lambda m: "0" * 64, value)
        value = value.replace(self.home, FAKE_HOME)
        value = re.sub(rf"\b{re.escape(self.user)}\b", FAKE_USER, value)
        return value

    def signature(self, real):
        """A stand-in with the length of the real signature."""
        unit = "c3ludGhldGlj"  # base64 of "synthetic"
        return (unit * (len(real) // len(unit) + 1))[: len(real)]

    def walk(self, value, key=None):
        if isinstance(value, dict):
            return {k: self.walk(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.walk(v, key) for v in value]
        if isinstance(value, str):
            if key == "signature" and value:
                return self.signature(value)
            return self.text(value)
        return value

    def tool(self, tool):
        """Keeps a tool's name and schema shape. Drops the prose."""

        def strip(value, key=None):
            if isinstance(value, dict):
                return {k: strip(v, k) for k, v in value.items()}
            if isinstance(value, list):
                return [strip(v) for v in value]
            if key == "description" and isinstance(value, str):
                return STAND_IN.format(n=len(value), what="tool description")
            return value

        return strip(tool)

    def reminder(self, text):
        if text.lstrip().startswith("<system-reminder>"):
            inner = STAND_IN.format(n=len(text), what="system reminder")
            return f"<system-reminder>\n{inner}\n</system-reminder>"
        return text

    def messages_body(self, body):
        system = body.get("system")
        if isinstance(system, list):
            for index, block in enumerate(system):
                # Block 0 is the attribution line and block 1 is one sentence.
                if index >= 2 and isinstance(block.get("text"), str):
                    block["text"] = STAND_IN.format(n=len(block["text"]), what="system prompt")
        elif isinstance(system, str):
            body["system"] = STAND_IN.format(n=len(system), what="system prompt")

        for message in body.get("messages", []):
            content = message.get("content")
            if message.get("role") == "system":
                what = "mid-conversation system message"
                if isinstance(content, str):
                    first_line = content.split("\n", 1)[0]
                    message["content"] = first_line + "\n" + STAND_IN.format(n=len(content), what=what)
                elif isinstance(content, list):
                    for block in content:
                        if isinstance(block.get("text"), str):
                            block["text"] = STAND_IN.format(n=len(block["text"]), what=what)
            elif isinstance(content, list):
                for block in content:
                    if block.get("type") == "text" and isinstance(block.get("text"), str):
                        block["text"] = self.reminder(block["text"])
            elif isinstance(content, str):
                message["content"] = self.reminder(content)

        if isinstance(body.get("tools"), list):
            body["tools"] = [self.tool(tool) for tool in body["tools"]]

        for safeguard in body.get("safeguards") or []:
            context = safeguard.get("classifier_context")
            if isinstance(context, dict):
                auto = context.get("auto_mode")
                if isinstance(auto, dict):
                    for name, rules in auto.items():
                        if isinstance(rules, list):
                            auto[name] = [
                                STAND_IN.format(n=len(rule), what="auto mode rule")
                                if isinstance(rule, str) and rule != "$defaults"
                                else rule
                                for rule in rules
                            ]
        return body

    def line(self, record):
        headers = []
        for name, value in record.get("headers", []):
            if name in HEADER_STAND_INS:
                value = HEADER_STAND_INS[name]
            elif RATELIMIT_RESET.match(name):
                value = "2026-12-21T00:00:00Z"
            headers.append([name, value])
        record["headers"] = headers
        record["ts_ms"] = 0

        body = record.get("body")
        if record["kind"] == "request" and isinstance(body, dict) and "messages" in body:
            record["body"] = self.messages_body(body)
        elif record["kind"] == "response" and isinstance(body, dict) and "client_data" in body:
            # The bootstrap reply holds per-account settings. Mask forwards it untouched.
            record["body"] = {"scrubbed": "bootstrap payload removed"}

        if isinstance(record.get("body_text"), str):
            record["body_text"] = SIGNATURE_IN_SSE.sub(
                lambda m: m.group(1) + self.signature(m.group(2)) + m.group(3),
                record["body_text"],
            )
        return self.walk(record)


def main(source, target):
    scrubber = Scrubber()
    out_lines = []
    with open(source, encoding="utf-8") as handle:
        for raw in handle:
            if raw.strip():
                record = scrubber.line(json.loads(raw))
                out_lines.append(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
    text = "\n".join(out_lines) + "\n"

    leaks = sorted(v for v in local_identity() if v.lower() in text.lower() and v != FAKE_USER)
    for pattern, label in [
        (r"sk-ant-[A-Za-z0-9_-]{8,}", "Anthropic key"),
        (r"Bearer\s+[A-Za-z0-9._-]{16,}", "bearer token"),
        (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JWT"),
        (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}", "email address"),
    ]:
        if re.search(pattern, text):
            leaks.append(label)
    if leaks:
        print(f"{source}: refusing to write, found: {', '.join(leaks)}", file=sys.stderr)
        return 1

    with open(target, "w", encoding="utf-8") as handle:
        handle.write(text)
    print(f"{target}: {len(out_lines)} lines, {len(text)} bytes")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
