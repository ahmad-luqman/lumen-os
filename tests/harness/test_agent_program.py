"""Exercise the actual JS loop and fd-3 ordering with an offline SDK test double."""

import json
import os
import shutil
import socket
import subprocess

import pytest
from lumen_harness import REPO_ROOT


@pytest.mark.parametrize("allow_step", [True, False])
def test_agent_program_waits_for_step_reply(tmp_path, allow_step):
    node = shutil.which("node")
    if not node:
        pytest.skip("host node unavailable; guest Node is covered by agent-heavy")
    script = tmp_path / "agent.mjs"
    shutil.copyfile(REPO_ROOT / "tools/lumen-agent/agent.mjs", script)
    sdk = tmp_path / "node_modules/@anthropic-ai/sdk"
    sdk.mkdir(parents=True)
    (sdk / "package.json").write_text('{"type":"module","exports":"./index.mjs"}')
    (sdk / "index.mjs").write_text("""
export default class Anthropic {
  constructor(options) {
    if (options.maxRetries !== 0) throw Error('unexpected retries');
    let n = 0;
    this.messages = { create: async (request) => {
      if (request.stream !== false || request.tools.length !== 4) throw Error('tool contract');
      if (n++ === 0) return { stop_reason: 'tool_use', content: [
        {type:'tool_use', id:'one', name:'write_file', input:{path:'hello.txt',content:'hello'}}] };
      const result = request.messages.at(-1).content[0];
      if (result.tool_use_id !== 'one' || JSON.parse(result.content) !== 'written') throw Error('missing result');
      return {stop_reason:'end_turn',content:[]};
    }};
  }
}
""")
    # Node's spawn maps the inherited socket into the child's fd 3. Python's
    # parent descriptors stay untouched, including pytest's own fd 3.
    wrapper = tmp_path / "launch.mjs"
    wrapper.write_text("""
import {spawn} from 'node:child_process';
const child = spawn(process.execPath, [process.argv[2], 'task'], {
  stdio: ['ignore', 'inherit', 'inherit', Number(process.env.CONTROL_FD)]
});
child.on('exit', code => { process.exitCode = code; });
""")
    with _channel() as (parent, child):
        process = subprocess.Popen(
            [node, str(wrapper), str(script)],
            cwd=tmp_path,
            env={**os.environ, "CONTROL_FD": str(child.fileno())},
            pass_fds=(child.fileno(),),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        child.close()
        parent.settimeout(10)
        stream = parent.makefile("rb")
        try:
            request = json.loads(stream.readline())
            assert request["op"] == "step" and request["tool"] == "write_file"
            assert len(request["input_sha256"]) == 64
            assert not (tmp_path / "hello.txt").exists()
            parent.sendall(
                json.dumps({"ok": allow_step, "snapshot": 7, "error": "snapshot refused"}).encode()
                + b"\n"
            )
            if allow_step:
                assert json.loads(stream.readline()) == {"op": "done", "summary": "end_turn"}
                assert (tmp_path / "hello.txt").read_text() == "hello"
                parent.sendall(b'{"ok":true}\n')
            stdout, stderr = process.communicate(timeout=10)
            assert process.returncode == (0 if allow_step else 1), (stdout, stderr)
            if not allow_step:
                assert not (tmp_path / "hello.txt").exists()
                assert b"control refused" in stderr
        finally:
            stream.close()
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=10)


def _channel():
    from contextlib import contextmanager

    @contextmanager
    def pair():
        parent, child = socket.socketpair()
        try:
            yield parent, child
        finally:
            parent.close()
            child.close()

    return pair()
