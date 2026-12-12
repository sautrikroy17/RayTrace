#!/usr/bin/env node
/**
 * Records Codex's submitted prompt through the authenticated local sandbox
 * bridge. Codex supplies the prompt directly in its UserPromptSubmit event;
 * RayTrace does not need to parse Codex's unstable transcript format.
 * Always exits silently so a stopped bridge never blocks the agent.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const BROKER = `${process.env.RAYTRACE_BROKER || 'http://192.168.5.2:8799'}/raytace/ingest/codex`;
const MAX_EVENT = 2_000_000;
const home = process.env.HOME || '/home/node';
const chunks = [];
let size = 0;
try {
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_EVENT) process.exit(0);
    chunks.push(chunk);
  }
  const event = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (event.hook_event_name !== 'UserPromptSubmit' || typeof event.prompt !== 'string'
    || !event.prompt.trim() || typeof event.session_id !== 'string' || typeof event.turn_id !== 'string') process.exit(0);
  await fetch(BROKER, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-raytace-sandbox-token': readFileSync(join(home, '.raytace', 'sandbox-token'), 'utf8').trim() },
    body: JSON.stringify({
      session_id: event.session_id,
      turn_id: event.turn_id,
      model: event.model,
      prompt: event.prompt,
      // A Playground fork carries its own rtf- id while reusing the parent
      // sandbox's token, so the proxy files its prompts under the fork.
      ...(/^rtf-[a-f0-9]{32}$/.test(process.env.RAYTRACE_SESSION ?? '') ? { fork: process.env.RAYTRACE_SESSION } : {}),
    }),
    signal: AbortSignal.timeout(800),
  });
} catch { /* RayTrace not running, or a malformed event: stay silent */ }
