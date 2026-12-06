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

        def post(body, *, key="lumen-dummy", expected_status=200):
            raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            raw.settimeout(10)
            raw.connect(str(net.socket("claude")))
            with trust.wrap_socket(raw, server_hostname="10.0.2.100") as client:
                data = json.dumps(body).encode()
                client.sendall(
                    b"POST /v1/messages HTTP/1.0\r\nx-api-key: "
                    + key.encode()
                    + b"\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(data)).encode()
                    + b"\r\n\r\n"
                    + data
                )
                response = http.client.HTTPResponse(client)
                response.begin()
                assert response.status == expected_status
                return json.loads(response.read())

        # Wrong API key gets 403 without advancing the script.
        assert post(payload(), key="wrong-key", expected_status=403)["type"] == "error"

        body = payload()
        for name, value in [
            ("write_file", "written"),
            ("run", {"code": 1, "output": "wget: Permission denied"}),
            ("request_grant", {"granted": False}),
        ]:
            message = post(body)
            assert message["stop_reason"] == "tool_use"
            assert message["content"][0]["name"] == name
            if name == "run":
                # Non-dict tool result answers 400 rather than dropping the connection.
                bad = json.loads(json.dumps(body))
                result(bad, message, "not-a-dict")
                assert post(bad, expected_status=400)["type"] == "error"
            result(body, message, value)
        assert post(body)["stop_reason"] == "end_turn"
        assert len(mock.requests) == 4
        assert net.accepted("http") == 0
        assert net.wait_idle(service="claude", min_accepted=6)


def test_mock_claude_rejects_missing_result_and_successful_wget():
    mock = MockClaude()
    with pytest.raises(ValueError, match="non-streaming"):
        mock.message({**payload(), "stream": True})
    with pytest.raises(ValueError, match="model"):
        mock.message({**payload(), "model": "claude-sonnet-5-5"})
    with pytest.raises(ValueError, match="four tools"):
        mock.message({**payload(), "tools": [{"name": "read_file"}]})

    body = payload()
    first = mock.message(body)
    with pytest.raises(ValueError, match="history"):
        mock.message(body)
    bad_id = json.loads(json.dumps(body))
    result(bad_id, first, "written")
    bad_id["messages"][-1]["content"][0]["tool_use_id"] = "wrong_id"
    with pytest.raises(ValueError, match="wrong tool result"):
        mock.message(bad_id)
    bad_item = json.loads(json.dumps(body))
    bad_item["messages"].extend(
        [{"role": "assistant", "content": first["content"]}, {"role": "user", "content": ["oops"]}]
    )
    with pytest.raises(ValueError, match="wrong tool result"):
        mock.message(bad_item)

    result(body, first, "written")
    second = mock.message(body)
    for bad_wget in (
        "not-a-dict",
        {"code": 0, "output": "wget: Permission denied"},
        {"code": None, "output": "wget: Permission denied"},
        {"code": 1, "output": "connected ok"},
    ):
        attempt = json.loads(json.dumps(body))
        result(attempt, second, bad_wget)
        with pytest.raises(ValueError, match="wget was not denied"):
            mock.message(attempt)
    result(body, second, {"code": 1, "output": "wget: Permission denied"})
    third = mock.message(body)
    bad_grant = json.loads(json.dumps(body))
    result(bad_grant, third, {"granted": True})
    with pytest.raises(ValueError, match="grant was not denied"):
        mock.message(bad_grant)
    assert len(mock.requests) == 3


def test_handler_service_rejects_port_or_name_collision(packages):
    for services in [{"http": (8443, MockClaude())}, {"claude": (443, MockClaude())}]:
        with pytest.raises(ValueError, match="unique"):
            NetFixture(**packages, https_handlers=services)
