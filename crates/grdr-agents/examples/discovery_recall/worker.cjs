// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { writeFileSync } = require('node:fs');
const { createConnection } = require('node:net');
const { setTimeout: delay } = require('node:timers/promises');

function effect(tool) {
  if (tool === 'x') {
    execFileSync(process.execPath, ['-e', ''], { timeout: 5000 });
  } else if (tool === 'f') {
    writeFileSync(`tool-output-${randomUUID()}.txt`, 'reviewed\n', { flag: 'wx' });
  } else if (tool === 'i') {
    return 'REVIEWED'.toLowerCase();
  }
}

async function main() {
  const [port, turns, fresh, auxiliary, toolDelay] = process.argv.slice(2);
  const connect = () => {
    const socket = createConnection({ host: '127.0.0.1', port: Number(port), noDelay: true });
    socket.setTimeout(10000, () => socket.destroy(new Error('replay timeout')));
    return socket;
  };
  effect(auxiliary);
  let socket = connect();
  try {
    let replies = socket[Symbol.asyncIterator]();
    socket.write(auxiliary);
    for (let turn = 0; turn < Number(turns); turn++) {
      if (turn && fresh === '1') {
        socket.end();
        socket = connect();
        replies = socket[Symbol.asyncIterator]();
      }
      socket.write('m');
      const { value } = await replies.next();
      const tool = value?.toString('ascii');
      if (!['x', 'f', 'i', '-'].includes(tool)) {
        throw new Error('invalid replay response');
      }
      await delay(Number(toolDelay));
      effect(tool);
      socket.write(tool);
    }
    socket.end();
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

main().catch(() => { process.exitCode = 1; });
