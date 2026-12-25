#!/usr/bin/env python3
"""Live check of a running bridge: two parallel tool calls, answered in a second request.

Sends two harmless requests on your subscription. The "tools" are made up here; nothing
runs. Usage: python3 -I smoke.py [--url http://127.0.0.1:8789] [--model claude-sonnet-5-6]
Set CLAUDE_BRIDGE_SECRET if the bridge has one.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

p = argparse.ArgumentParser()
p.add_argument("--url", default="http://127.0.0.1:8789")
p.add_argument("--model", default="claude-sonnet-5-6")
args = p.parse_args()

TOOLS = [{"name": "get_weather", "description": "Current weather for one city",
          "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}]


def post(messages):
    body = {"model": args.model, "max_tokens": 2000, "tools": TOOLS, "messages": messages,
            "system": "Use the tools. When you need several results, request them all at once."}
    req = urllib.request.Request(args.url + "/v1/messages", json.dumps(body).encode(), {
        "content-type": "application/json", "x-api-key": os.environ.get("CLAUDE_BRIDGE_SECRET", "")})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.headers["x-bridge-mode"], json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"FAIL: HTTP {e.code}: {e.read().decode()}")


history = [{"role": "user", "content": "Compare the weather in Paris and Oslo right now."}]
mode, msg = post(history)
calls = [b for b in msg["content"] if b["type"] == "tool_use"]
print(f"1: mode={mode} stop={msg['stop_reason']} model={msg['model']} calls={[c['input'] for c in calls]}")
if not calls or any(c["name"] != "get_weather" for c in calls):
    sys.exit("FAIL: no usable tool_use came back")

answers = [{"type": "tool_result", "tool_use_id": c["id"], "content": f"{11 + 6 * i} C, marker-{i}7"}
           for i, c in enumerate(calls)]
mode, msg = post(history + [{"role": "assistant", "content": msg["content"]}, {"role": "user", "content": answers}])
text = "".join(b.get("text", "") for b in msg["content"])
print(f"2: mode={mode} stop={msg['stop_reason']} usage={msg['usage']}\n{text}")
if mode != "warm":
    sys.exit("FAIL: the second request did not continue the open session")
if "11" not in text:
    sys.exit("FAIL: the tool result does not seem to have reached the model")
print("PASS" if len(calls) > 1 else "PASS, but the model made one call at a time; run it again to see parallel calls")
