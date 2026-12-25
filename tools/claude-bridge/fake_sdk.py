#!/usr/bin/env python3
"""Stand-in for claude_agent_sdk, for tests only. No network, no account.

It copies what the real CLI (2.1.358) did when it was driven against a fake API:
stream events, then a sequential PreToolUse hook + handler per tool call, then the
results sent natively in the next model request. Run directly, it serves the bridge
with this fake behind it (used by roundtrip_test.go).
"""
from __future__ import annotations

import asyncio
import itertools
import json
import pathlib
import sys
import tempfile
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))  # python3 -I leaves it out
import bridge  # noqa: E402

ids = itertools.count(1)
clients: list["ClaudeSDKClient"] = []


class ClaudeAgentOptions(SimpleNamespace):
    pass


class ToolAnnotations(SimpleNamespace):
    pass


@dataclass
class HookMatcher:
    matcher: str | None = None
    hooks: list = field(default_factory=list)
    on_failure: str | None = None


@dataclass
class StreamEvent:
    event: dict


@dataclass
class SystemMessage:
    subtype: str
    data: dict


@dataclass
class AssistantMessage:
    content: list
    error: str | None = None


@dataclass
class ResultMessage:
    subtype: str = "success"
    result: str | None = None
    terminal_reason: str | None = "completed"
    api_error_status: int | None = None


def tool(name: str, description: str, input_schema: dict, annotations: Any = None) -> Any:
    return lambda fn: SimpleNamespace(name=name, description=description, input_schema=input_schema,
                                      annotations=annotations, handler=fn)


def create_sdk_mcp_server(name: str, version: str = "1", tools: list | None = None) -> dict:
    return {"type": "sdk", "name": name, "tools": tools or []}


def text(t: str) -> dict:
    return {"type": "text", "text": t}


def call(name: str, **args: Any) -> dict:
    return {"type": "tool_use", "id": f"toolu_{next(ids)}", "name": bridge.PREFIX + name, "input": args}


def default_model(messages: list[dict]) -> tuple[list[dict], str]:
    """Two parallel calls for a prompt with 'whoami', then a summary of the results."""
    results = [b for b in messages[-1]["content"] if b["type"] == "tool_result"]
    if results:
        return [text("; ".join(f"{b['tool_use_id']}={b['content'][0]['text']}" for b in results))], "end_turn"
    if "whoami" in json.dumps(messages[-1]):
        return [text("Checking."), call("bash", command="id"), call("bash", command="uname")], "tool_use"
    return [text("OK")], "end_turn"


class ClaudeSDKClient:
    model = staticmethod(default_model)
    extra_tools: list[str] = []

    def __init__(self, options: Any):
        self.options = options
        self.system = pathlib.Path(options.system_prompt["path"]).read_text(encoding="utf-8")
        self.requests: list[list[dict]] = []  # what each model request would contain
        self.out: asyncio.Queue = asyncio.Queue()
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.connected = False
        clients.append(self)

    async def connect(self) -> None:
        self.connected = True
        self.task = asyncio.create_task(self._loop())

    async def disconnect(self) -> None:
        self.connected = False
        self.task.cancel()

    async def query(self, prompt: Any) -> None:
        async for m in prompt:
            self.inbox.put_nowait(m["message"])

    async def receive_messages(self) -> Any:
        while True:
            m = await self.out.get()
            if m is None:
                return
            yield m

    async def _loop(self) -> None:
        history: list[dict] = []
        server = self.options.mcp_servers.get("g", {"tools": []})
        handlers = {bridge.PREFIX + t.name: t.handler for t in server["tools"]}
        while True:
            history.append(await self.inbox.get())
            self.out.put_nowait(SystemMessage("init", {"tools": [*handlers, *self.extra_tools]}))
            while True:
                self.requests.append(json.loads(json.dumps(history)))
                reply = self.model(history)
                if not isinstance(reply, tuple):  # scripted SDK messages, for error cases
                    for m in reply:
                        self.out.put_nowait(m)
                    break
                blocks, stop = reply
                self._stream(blocks, stop)
                history.append({"role": "assistant", "content": blocks})
                calls = [b for b in blocks if b["type"] == "tool_use"]
                if not calls:
                    await asyncio.sleep(0.01)  # the result trails the message
                    self.out.put_nowait(ResultMessage())
                    break
                results = [await self._run(handlers, b) for b in calls]
                while not self.inbox.empty():
                    results += self.inbox.get_nowait()["content"]
                history.append({"role": "user", "content": results})

    async def _run(self, handlers: dict, block: dict) -> dict:
        hook = self.options.hooks["PreToolUse"][0].hooks[0]
        verdict = await hook({"tool_name": block["name"], "tool_input": block["input"]}, block["id"], {})
        if verdict:
            return {"type": "tool_result", "tool_use_id": block["id"], "content": [text("denied")], "is_error": True}
        r = await handlers[block["name"]](block["input"])
        return {"type": "tool_result", "tool_use_id": block["id"], "content": r["content"],
                **({"is_error": True} if r.get("is_error") else {})}

    def _stream(self, blocks: list[dict], stop: str) -> None:
        def ev(kind: str, **kw: Any) -> None:
            self.out.put_nowait(StreamEvent({"type": kind, **kw}))
        ev("message_start", message={"id": "msg_fake", "type": "message", "role": "assistant",
                                     "model": self.options.model, "content": [], "stop_reason": None,
                                     "usage": {"input_tokens": 12, "cache_read_input_tokens": 40, "output_tokens": 1}})
        for i, b in enumerate(blocks):
            if b["type"] == "text":
                ev("content_block_start", index=i, content_block=text(""))
                ev("content_block_delta", index=i, delta={"type": "text_delta", "text": b["text"]})
            else:
                ev("content_block_start", index=i, content_block={**b, "input": {}})
                raw = json.dumps(b["input"])
                for part in (raw[:5], raw[5:]):
                    ev("content_block_delta", index=i, delta={"type": "input_json_delta", "partial_json": part})
            ev("content_block_stop", index=i)
        ev("message_delta", delta={"stop_reason": stop, "stop_sequence": None}, usage={"output_tokens": 9})
        ev("message_stop")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        server = bridge.Server(0, bridge.Bridge(sys.modules[__name__], root))
        print(server.server_port, flush=True)
        server.serve_forever()
