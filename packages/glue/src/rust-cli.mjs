// Bounded, shell-free client for the Rust native CLI (`sqlward analyze-json`).
//
// The binary path is supplied explicitly by the caller; PATH is never searched.
// The child runs with an empty environment, receives the request on stdin and
// must answer with one strict-JSON ChildAnalyzeResponse on stdout.

import { spawn } from 'node:child_process';
import { GlueError, fail } from './errors.mjs';
import { parseStrictJson } from './strict-json.mjs';

export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_STDOUT_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_STDIN_BYTES = 1024 * 1024;

/**
 * @param {{
 *   binary: string,
 *   request: Record<string, unknown>,
 *   timeoutMs?: number,
 *   maxStdoutBytes?: number,
 *   maxStdinBytes?: number,
 * }} options
 * @returns {Promise<unknown>} the `result` field of a successful ChildAnalyzeResponse
 */
export async function runAnalyzeJson(options) {
  const {
    binary,
    request,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxStdoutBytes = DEFAULT_MAX_STDOUT_BYTES,
    maxStdinBytes = DEFAULT_MAX_STDIN_BYTES,
  } = options;

  if (typeof binary !== 'string' || binary.length === 0) {
    fail('INVALID_BINARY', 'native binary path is required');
  }
  const payload = Buffer.from(JSON.stringify(request), 'utf8');
  if (payload.byteLength > maxStdinBytes) fail('INPUT_TOO_LARGE', 'request exceeds configured byte limit');

  return new Promise((resolve, reject) => {
    const child = spawn(binary, ['analyze-json'], {
      shell: false,
      env: {},
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true,
    });

    const chunks = [];
    let total = 0;
    let settled = false;

    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };

    const killChild = () => {
      try {
        child.kill('SIGKILL');
      } catch {
        // already exited
      }
    };

    const timer = setTimeout(() => {
      killChild();
      settle(reject, new GlueError('CHILD_TIMEOUT', 'native child process exceeded time limit'));
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      total += chunk.byteLength;
      if (total > maxStdoutBytes) {
        killChild();
        settle(reject, new GlueError('CHILD_OUTPUT_TOO_LARGE', 'native child output exceeded byte limit'));
        return;
      }
      chunks.push(chunk);
    });

    child.on('error', () => {
      settle(reject, new GlueError('CHILD_SPAWN_FAILED', 'native child process could not be started'));
    });

    child.on('close', (code) => {
      if (settled) return;
      if (code !== 0) {
        settle(reject, new GlueError('CHILD_EXIT_NONZERO', 'native child process failed'));
        return;
      }
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        const response = parseStrictJson(text, { maxBytes: maxStdoutBytes });
        if (!response || typeof response !== 'object' || response.ok !== true) {
          settle(reject, new GlueError('CHILD_RESPONSE_ERROR', 'native child returned an error response'));
          return;
        }
        settle(resolve, response.result);
      } catch (err) {
        settle(reject, new GlueError(err?.code ?? 'CHILD_RESPONSE_INVALID', 'native child response is invalid'));
      }
    });

    child.stdin.on('error', () => {
      // EPIPE when the child exits early; the close handler reports the failure.
    });
    child.stdin.end(payload);
  });
}