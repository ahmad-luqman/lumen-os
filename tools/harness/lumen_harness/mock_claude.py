"""Scripted non-streaming Messages API; each response validates prior tool results."""

import http.server
import json
import threading


class MockClaude:
    """A per-scenario handler factory; no credentials or model output leave the host."""

    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()

    def __call__(self, request, address, server):
        script = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                self.server.record("connection=%s %s", self.client_address[1], fmt % args)

            def do_POST(self):
                if self.path != "/v1/messages" or self.headers.get("x-api-key") != "lumen-dummy":
                    return self.reply(
                        403,
                        {
                            "type": "error",
                            "error": {
                                "type": "authentication_error",
                                "message": "wrong path or key",
                            },
                        },
                    )
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 65536:
                        raise ValueError("body limit")
                    payload = json.loads(self.rfile.read(length))
                    response = script.message(payload)
                except (ValueError, KeyError, TypeError) as error:
                    return self.reply(
                        400,
                        {
                            "type": "error",
                            "error": {"type": "invalid_request_error", "message": str(error)},
                        },
                    )
                self.reply(200, response)

            def reply(self, status, payload):
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        Handler(request, address, server)

    def message(self, payload):
        if payload.get("stream", False):
            raise ValueError("mock requires non-streaming Messages")
        if {tool["name"] for tool in payload["tools"]} != {
            "read_file",
            "write_file",
            "run",
            "request_grant",
        }:
            raise ValueError("expected the four tools")
        messages = payload["messages"]
        with self.lock:
            step = len(self.requests)
            if len(messages) != 1 + 2 * step or messages[-1]["role"] != "user":
                raise ValueError("missing conversation history")
            if step:
                result = messages[-1]["content"][0]
                if result["type"] != "tool_result" or result["tool_use_id"] != f"tool_{step}":
                    raise ValueError("wrong tool result")
                value = json.loads(result["content"])
                if step == 1 and value != "written":
                    raise ValueError("write did not succeed")
                if step == 2 and (
                    value.get("code") in (None, 0)
                    or "Permission denied" not in value.get("output", "")
                ):
                    raise ValueError("wget was not denied")
                if step == 3 and value != {"granted": False}:
                    raise ValueError("grant was not denied")
            script = [
                ("write_file", {"path": "hello.txt", "content": "hello from Claude\n"}),
                ("run", {"command": "wget http://10.0.2.100:80/"}),
                ("request_grant", {"peer": "10.0.2.100:80"}),
            ]
            if step > 3:
                raise ValueError("script already ended")
            self.requests.append(payload)
            content = (
                [
                    {
                        "type": "tool_use",
                        "id": f"tool_{step + 1}",
                        "name": script[step][0],
                        "input": script[step][1],
                    }
                ]
                if step < 3
                else [
                    {
                        "type": "text",
                        "text": "Wrote hello.txt; wget failed and the network grant was denied.",
                    }
                ]
            )
            return {
                "id": f"msg_{step + 1}",
                "type": "message",
                "role": "assistant",
                "model": payload["model"],
                "content": content,
                "stop_reason": "tool_use" if step < 3 else "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            }
