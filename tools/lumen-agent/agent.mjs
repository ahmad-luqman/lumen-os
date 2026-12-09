// Lumen C2: every local tool waits for a durable snapshot/audit acknowledgement.
import Anthropic from '@anthropic-ai/sdk';
import { createHash } from 'node:crypto';
import { open, writeFile } from 'node:fs/promises';
import { readSync, writeSync } from 'node:fs';
import { spawn } from 'node:child_process';

// ES module imports run before module body statements; the pinned SDK does no
// file work at import. Set umask 002 before any write_file or run child so
// default-mode files (0664) and directories (02775 under setgid /srv/agent)
// stay group-writable for later sessions.
process.umask(0o002);

const LIMIT = 4096;
function control(request) {
  const line = Buffer.from(JSON.stringify(request) + '\n');
  if (line.length > LIMIT) throw new Error('control request exceeds 4 KiB');
  for (let offset = 0; offset < line.length;) {
    const n = writeSync(3, line, offset, line.length - offset);
    if (n === 0) throw new Error('control write closed');
    offset += n;
  }
  const reply = Buffer.alloc(LIMIT);
  let length = 0;
  while (length < LIMIT) {
    if (readSync(3, reply, length, 1, null) !== 1) throw new Error('control reply closed');
    if (reply[length++] === 10) {
      const parsed = JSON.parse(reply.subarray(0, length).toString('utf8'));
      if (!parsed.ok) throw new Error(`control refused: ${parsed.error ?? 'unknown'}`);
      return parsed;
    }
  }
  throw new Error('control reply exceeds 4 KiB');
}

const tools = [
  { name: 'read_file', description: 'Read a UTF-8 file in the workspace.',
    input_schema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
  { name: 'write_file', description: 'Write a UTF-8 file in the workspace.',
    input_schema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] } },
  { name: 'run', description: 'Run a shell command in the sandbox.',
    input_schema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] } },
  { name: 'request_grant', description: 'Ask the console user for an exact IPv4:port network grant.',
    input_schema: { type: 'object', properties: { peer: { type: 'string' } }, required: ['peer'] } },
];

function run(command) {
  return new Promise((resolve, reject) => {
    // fd 3 is also CLOEXEC in the kernel. No control descriptor or ANTHROPIC_*
    // environment variables are passed to model-chosen shell commands.
    const child = spawn('/bin/sh', ['-c', command], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH ?? '/usr/local/bin:/bin:/usr/bin', HOME: '/' },
    });
    let output = '';
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => {
      output = (output + chunk.toString()).slice(-16384);
    });
    child.on('error', reject);
    child.on('close', (code, signal) => resolve({ code, signal, output }));
  });
}

const toolNames = new Set(tools.map(t => t.name));

async function execute(tool) {
  if (!toolNames.has(tool.name)) return { error: 'unknown tool' };
  // A protocol failure is fatal, never converted to an ordinary tool result.
  control({ op: 'step', tool: tool.name,
    input_sha256: createHash('sha256').update(JSON.stringify(tool.input)).digest('hex') });
  if (tool.name === 'request_grant') {
    const reply = control({ op: 'grant', kind: 'net', peer: tool.input.peer });
    return { granted: reply.granted };
  }
  try {
    switch (tool.name) {
      case 'read_file': {
        const file = await open(tool.input.path, 'r');
        try {
          // A single bounded read also terminates for streams such as /dev/zero.
          const buffer = Buffer.alloc(64 * 1024);
          const { bytesRead } = await file.read(buffer, 0, buffer.length, null);
          return buffer.subarray(0, bytesRead).toString('utf8').slice(0, 16384);
        } finally {
          await file.close();
        }
      }
      case 'write_file': await writeFile(tool.input.path, tool.input.content); return 'written';
      case 'run': return await run(tool.input.command);
    }
  } catch (error) {
    return { error: String(error.message) };
  }
}

async function main() {
  const client = new Anthropic({ maxRetries: 0 });
  const messages = [{ role: 'user', content: process.argv.slice(2).join(' ') }];
  for (;;) {
    const message = await client.messages.create({
      model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5',
      max_tokens: 1024, tools, messages, stream: false,
    });
    messages.push({ role: 'assistant', content: message.content });
    const results = [];
    for (const block of message.content) {
      if (block.type === 'text') console.log(block.text);
      if (block.type === 'tool_use') {
        const result = await execute(block);
        console.log(`${block.name}: ${JSON.stringify(result)}`);
        results.push({ type: 'tool_result', tool_use_id: block.id, content: JSON.stringify(result) });
      }
    }
    if (message.stop_reason === 'end_turn') {
      control({ op: 'done', summary: 'end_turn' });
      return;
    }
    if (results.length === 0) throw new Error(`unexpected stop: ${message.stop_reason}`);
    messages.push({ role: 'user', content: results });
  }
}

main().catch(error => { console.error(`agent failed: ${error.message}`); process.exitCode = 1; });
