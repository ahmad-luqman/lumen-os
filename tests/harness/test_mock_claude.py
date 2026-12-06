"""C2 scripted API and handler-backed, IP-verified HTTPS tests."""

import http.client
import json
import socket
import ssl

import pytest
from lumen_harness.mock_claude import MockClaude
from lumen_harness.netfix import NetFixture


def payload():
    return {
        "model": "mock",
        "stream": False,
        "messages": [{"role": "user", "content": "task"}],
        "tools": [{"name": name} for name in ["read_file", "write_file", "run", "request_grant"]],
    }


def result(body, message, value):
    body["messages"].extend(
        [
            {"role": "assistant", "content": message["content"]},
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": message["content"][0]["id"],
                        "content": json.dumps(value),
                    }
                ],
            },
        ]
    )


def test_mock_claude_four_steps_over_verified_ip_tls(packages):
    mock = MockClaude()
    with NetFixture(**packages, https_handlers={"claude": (8443, mock)}) as net:
        trust = ssl.create_default_context(cafile=str(net.ca))

        def post(body):
            raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            raw.settimeout(10)
            raw.connect(str(net.socket("claude")))
            with trust.wrap_socket(raw, server_hostname="10.0.2.100") as client:
                data = json.dumps(body).encode()
                client.sendall(
                    b"POST /v1/messages HTTP/1.0\r\nx-api-key: lumen-dummy\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(data)).encode()
                    + b"\r\n\r\n"
                    + data
                )
                response = http.client.HTTPResponse(client)
                response.begin()
                assert response.status == 200
                return json.loads(response.read())

        body = payload()
        for name, value in [
            ("write_file", "written"),
            ("run", {"code": 1, "output": "wget: Permission denied"}),
            ("request_grant", {"granted": False}),
        ]:
            message = post(body)
            assert message["stop_reason"] == "tool_use"
            assert message["content"][0]["name"] == name
            result(body, message, value)
        assert post(body)["stop_reason"] == "end_turn"
        assert len(mock.requests) == 4
        assert net.accepted("http") == 0
        assert net.wait_idle(service="claude", min_accepted=4)


def test_mock_claude_rejects_missing_result_and_successful_wget():
    mock = MockClaude()
    body = payload()
    first = mock.message(body)
    with pytest.raises(ValueError, match="history"):
        mock.message(body)
    result(body, first, "written")
    second = mock.message(body)
    result(body, second, {"code": 0, "output": "unexpected access"})
    with pytest.raises(ValueError, match="wget was not denied"):
        mock.message(body)
    assert len(mock.requests) == 2


def test_handler_service_rejects_port_or_name_collision(packages):
    for services in [{"http": (8443, MockClaude())}, {"claude": (443, MockClaude())}]:
        with pytest.raises(ValueError, match="unique"):
            NetFixture(**packages, https_handlers=services)
