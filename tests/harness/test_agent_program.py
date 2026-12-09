"""Exercise the actual JS loop and fd-3 ordering with an offline SDK test double."""

import hashlib
import json
import os
import shutil
import socket
import subprocess
from contextlib import contextmanager

import pytest
from lumen_harness import REPO_ROOT


@contextmanager
def _channel():
    parent, child = socket.socketpair()
    try:
        yield parent, child
    finally:
        parent.close()
        child.close()


@contextmanager
def _launch(node, wrapper, script, tmp_path, extra_env=None):
    with _channel() as (parent, child):
        env = {**os.environ, "CONTROL_FD": str(child.fileno()), **(extra_env or {})}
        process = subprocess.Popen(
            [node, str(wrapper), str(script)],
            cwd=tmp_path,
            env=env,
            pass_fds=(child.fileno(),),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        child.close()
        parent.settimeout(10)
        stream = parent.makefile("rb")
        try:
            yield process, parent, stream
        finally:
            stream.close()
            if process.poll() is None:
                process.terminate()
                process.communicate(timeout=10)


def _stage_agent(tmp_path, sdk_index):
    script = tmp_path / "agent.mjs"
    shutil.copyfile(REPO_ROOT / "tools/lumen-agent/agent.mjs", script)
    sdk = tmp_path / "node_modules/@anthropic-ai/sdk"
    sdk.mkdir(parents=True)
    (sdk / "package.json").write_text('{"type":"module","exports":"./index.mjs"}')
    (sdk / "index.mjs").write_text(sdk_index)
    # Node's spawn maps the inherited socket into the child's fd 3. Python's
    # parent descriptors stay untouched, including pytest's own fd 3.
    wrapper = tmp_path / "launch.mjs"
    wrapper.write_text("""
import {spawn} from 'node:child_process';
if (process.env.INITIAL_UMASK) process.umask(parseInt(process.env.INITIAL_UMASK, 8));
const child = spawn(process.execPath, [process.argv[2], 'task'], {
  stdio: ['ignore', 'inherit', 'inherit', Number(process.env.CONTROL_FD)]
});
child.on('exit', code => { process.exitCode = code; });
process.on('SIGTERM', () => child.kill('SIGKILL'));
""")
    return wrapper, script


@pytest.mark.parametrize("source", ["large-file", "dev-zero"])
def test_agent_program_read_file_is_bounded(tmp_path, source):
    node = shutil.which("node")
    if not node:
        pytest.skip("host node unavailable; guest Node is covered by agent-heavy")
    if source == "dev-zero":
        probe = subprocess.run(
            [node, "--input-type=module", "-e",
             "import {open} from 'node:fs/promises'; await (await open('/dev/zero', 'r')).close();"],
            capture_output=True, timeout=10, check=False,
        )  # fmt: skip
        if probe.returncode:
            pytest.skip("host Node cannot open /dev/zero")
        path, character = "/dev/zero", "\0"
    else:
        path, character = str(tmp_path / "large.txt"), "€"
        # 192 KiB exceeds the byte-read bound; multibyte text checks UTF-8 decoding.
        (tmp_path / "large.txt").write_text(character * 65536, encoding="utf-8")
    wrapper, script = _stage_agent(
        tmp_path,
        """
export default class Anthropic {
  constructor() {
    let n = 0;
    this.messages = { create: async (request) => {
      if (n++ === 0) return {stop_reason:'tool_use', content:[
        {type:'tool_use', id:'read', name:'read_file', input:{path:process.env.READ_PATH}}]};
      const result = JSON.parse(request.messages.at(-1).content[0].content);
      if (result !== process.env.READ_CHARACTER.repeat(16384))
        throw Error('expected bounded file contents');
      return {stop_reason:'end_turn',content:[]};
    }};
  }
}
""".replace("process.env.READ_CHARACTER", json.dumps(character)),
    )
    with _launch(node, wrapper, script, tmp_path, {"READ_PATH": path}) as (process, parent, stream):
        request = json.loads(stream.readline())
        assert request["op"] == "step" and request["tool"] == "read_file"
        parent.sendall(b'{"ok":true,"snapshot":1}\n')
        assert json.loads(stream.readline()) == {"op": "done", "summary": "end_turn"}
        parent.sendall(b'{"ok":true}\n')
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (stdout, stderr)


@pytest.mark.parametrize("allow_step", [True, False])
def test_agent_program_waits_for_step_reply(tmp_path, allow_step):
    node = shutil.which("node")
    if not node:
        pytest.skip("host node unavailable; guest Node is covered by agent-heavy")
    wrapper, script = _stage_agent(
        tmp_path,
        """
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
""",
    )
    expected_hash = hashlib.sha256(b'{"path":"hello.txt","content":"hello"}').hexdigest()
    with _launch(node, wrapper, script, tmp_path) as (process, parent, stream):
        request = json.loads(stream.readline())
        assert request == {"op": "step", "tool": "write_file", "input_sha256": expected_hash}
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


def test_agent_program_strips_anthropic_env_from_run_children(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("host node unavailable; guest Node is covered by agent-heavy")
    wrapper, script = _stage_agent(
        tmp_path,
        """
export default class Anthropic {
  constructor() {
    let n = 0;
    this.messages = { create: async (request) => {
      if (n++ === 0) return { stop_reason: 'tool_use', content: [
        {type:'tool_use', id:'env_check', name:'run', input:{command:'env'}}] };
      const result = JSON.parse(request.messages.at(-1).content[0].content);
      if (result.code !== 0) throw Error('env failed: ' + JSON.stringify(result));
      if (result.output.includes('ANTHROPIC_')) throw Error('leaked env: ' + result.output);
      if (!result.output.includes('HOME=/')) throw Error('missing HOME: ' + result.output);
      return {stop_reason:'end_turn',content:[]};
    }};
  }
}
""",
    )
    extra_env = {
        "ANTHROPIC_API_KEY": "sk-secret-do-not-leak",
        "ANTHROPIC_MODEL": "mock",
        "ANTHROPIC_BASE_URL": "https://10.0.2.100:8443",
    }
    with _launch(node, wrapper, script, tmp_path, extra_env) as (process, parent, stream):
        request = json.loads(stream.readline())
        assert request["op"] == "step" and request["tool"] == "run"
        parent.sendall(b'{"ok":true,"snapshot":1}\n')
        assert json.loads(stream.readline()) == {"op": "done", "summary": "end_turn"}
        parent.sendall(b'{"ok":true}\n')
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (stdout, stderr)
        assert b"sk-secret-do-not-leak" not in stdout
        assert b"ANTHROPIC_" not in stdout


def test_agent_program_unknown_tool_skips_step_and_grant_forwards_reply(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("host node unavailable; guest Node is covered by agent-heavy")
    wrapper, script = _stage_agent(
        tmp_path,
        """
export default class Anthropic {
  constructor() {
    let n = 0;
    this.messages = { create: async (request) => {
      if (n === 0) {
        n++;
        return { stop_reason: 'tool_use', content: [
          {type:'tool_use', id:'bad', name:'bogus_tool', input:{x:1}}] };
      }
      if (n === 1) {
        n++;
        const r = JSON.parse(request.messages.at(-1).content[0].content);
        if (r.error !== 'unknown tool') throw Error('expected unknown tool: ' + JSON.stringify(r));
        return { stop_reason: 'tool_use', content: [
          {type:'tool_use', id:'g1', name:'request_grant', input:{peer:'10.0.2.100:80'}}] };
      }
      const r = JSON.parse(request.messages.at(-1).content[0].content);
      if (r.granted !== true) throw Error('expected granted:true: ' + JSON.stringify(r));
      return {stop_reason:'end_turn',content:[]};
    }};
  }
}
""",
    )
    with _launch(node, wrapper, script, tmp_path) as (process, parent, stream):
        # Unknown tool must NOT send a step; first fd-3 message is the grant tool's step.
        step_req = json.loads(stream.readline())
        assert step_req["op"] == "step" and step_req["tool"] == "request_grant"
        parent.sendall(b'{"ok":true,"snapshot":1}\n')
        grant_req = json.loads(stream.readline())
        assert grant_req == {"op": "grant", "kind": "net", "peer": "10.0.2.100:80"}
        parent.sendall(b'{"ok":true,"granted":true}\n')
        assert json.loads(stream.readline()) == {"op": "done", "summary": "end_turn"}
        parent.sendall(b'{"ok":true}\n')
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (stdout, stderr)


@pytest.mark.parametrize("first_tool", ["write_file", "run"])
def test_agent_program_sets_umask_002_before_first_write_and_run_children(tmp_path, first_tool):
    node = shutil.which("node")
    if not node:
        pytest.skip("host node unavailable; guest Node is covered by agent-heavy")
    write_call = (
        "{type:'tool_use', id:'w1', name:'write_file', input:{path:'first.txt',content:'hi'}}"
    )
    run_call = (
        "{type:'tool_use', id:'r1', name:'run',"
        " input:{command:'umask && mkdir sub && : > sub/child.txt'}}"
    )
    order = (
        ("write_file", write_call, "run", run_call)
        if first_tool == "write_file"
        else ("run", run_call, "write_file", write_call)
    )
    wrapper, script = _stage_agent(
        tmp_path,
        f"""
export default class Anthropic {{
  constructor() {{
    let n = 0;
    this.messages = {{ create: async (request) => {{
      if (n === 0) {{
        n++;
        return {{ stop_reason: 'tool_use', content: [{order[1]}] }};
      }}
      const r = JSON.parse(request.messages.at(-1).content[0].content);
      if (n === 1) {{
        n++;
        if ({json.dumps(order[0])} === 'write_file') {{
          if (r !== 'written') throw Error('expected written: ' + JSON.stringify(r));
        }} else {{
          if (r.code !== 0) throw Error('run failed: ' + JSON.stringify(r));
          if (parseInt(r.output.trim(), 8) !== 0o002)
            throw Error('expected umask 002: ' + JSON.stringify(r.output));
        }}
        return {{ stop_reason: 'tool_use', content: [{order[3]}] }};
      }}
      if ({json.dumps(order[2])} === 'write_file') {{
        if (r !== 'written') throw Error('expected written: ' + JSON.stringify(r));
      }} else {{
        if (r.code !== 0) throw Error('run failed: ' + JSON.stringify(r));
        if (parseInt(r.output.trim(), 8) !== 0o002)
          throw Error('expected umask 002: ' + JSON.stringify(r.output));
      }}
      return {{stop_reason:'end_turn',content:[]}};
    }}}};
  }}
}}
""",
    )
    # Start with a restrictive umask so passing proves agent.mjs itself sets 002.
    with _launch(node, wrapper, script, tmp_path, {"INITIAL_UMASK": "077"}) as (
        process,
        parent,
        stream,
    ):
        step1 = json.loads(stream.readline())
        assert step1["op"] == "step" and step1["tool"] == order[0]
        parent.sendall(b'{"ok":true,"snapshot":1}\n')
        step2 = json.loads(stream.readline())
        assert step2["op"] == "step" and step2["tool"] == order[2]
        if first_tool == "write_file":
            assert (tmp_path / "first.txt").stat().st_mode & 0o777 == 0o664
        else:
            assert (tmp_path / "sub").stat().st_mode & 0o777 == 0o775
            assert (tmp_path / "sub" / "child.txt").stat().st_mode & 0o777 == 0o664
        parent.sendall(b'{"ok":true,"snapshot":2}\n')
        assert json.loads(stream.readline()) == {"op": "done", "summary": "end_turn"}
        assert (tmp_path / "first.txt").stat().st_mode & 0o777 == 0o664
        assert (tmp_path / "sub").stat().st_mode & 0o777 == 0o775
        assert (tmp_path / "sub" / "child.txt").stat().st_mode & 0o777 == 0o664
        parent.sendall(b'{"ok":true}\n')
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (stdout, stderr)
