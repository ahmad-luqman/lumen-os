"""Scripted non-streaming Messages API; each response validates prior tool results."""

import http.server
import json
import threading

SCRIPT = (
    ("write_file", {"path": "hello.txt", "content": "hello from Claude\n"}),
    ("run", {"command": "id -g; wget http://10.0.2.100:80/"}),
    ("request_grant", {"peer": "10.0.2.100:80"}),
)

_RESULT_CHECKS = {
    1: (lambda value: value == "written", "write did not succeed"),
    2: (
        lambda value: (
            isinstance(value, dict)
            and value.get("code") not in (None, 0)
            and isinstance(value.get("output"), str)
            and "Permission denied" in value["output"]
        ),
        "wget was not denied",
    ),
    3: (lambda value: value == {"granted": False}, "grant was not denied"),
}


class MockClaude:
    """A per-scenario handler factory; no credentials or model output leave the host."""

    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()

    def __call__(self, request, address, server):
        mock = self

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
                    response = mock.message(payload)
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
        if payload["model"] != "mock":
            raise ValueError("model from /etc/lumen-agent.env")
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
            if step > len(SCRIPT):
                raise ValueError("script already ended")
            if step:
                result = messages[-1]["content"][0]
                if (
                    not isinstance(result, dict)
                    or result.get("type") != "tool_result"
                    or result.get("tool_use_id") != f"tool_{step}"
                ):
                    raise ValueError("wrong tool result")
                value = json.loads(result["content"])
                predicate, message = _RESULT_CHECKS[step]
                if not predicate(value):
                    raise ValueError(message)
            self.requests.append(payload)
            if step < len(SCRIPT):
                tool_name, tool_input = SCRIPT[step]
                content = [
                    {
                        "type": "tool_use",
                        "id": f"tool_{step + 1}",
                        "name": tool_name,
                        "input": tool_input,
                    }
                ]
                stop_reason = "tool_use"
            else:
                content = [
                    {
                        "type": "text",
                        "text": "Wrote hello.txt; wget failed and the network grant was denied.",
                    }
                ]
                stop_reason = "end_turn"
            return {
                "id": f"msg_{step + 1}",
                "type": "message",
                "role": "assistant",
                "model": payload["model"],
                "content": content,
                "stop_reason": stop_reason,
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            }
