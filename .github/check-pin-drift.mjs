// ci-fast checks out the pinned Bedrock engine beside the consumer.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { checkPins } from '../../bedrock/packages/wiring-gate/index.ts';

const { pins } = JSON.parse(readFileSync('wiring-gate.config.json', 'utf8'));
const workflow = '.github/workflows/basics.yml';
const source = readFileSync(workflow, 'utf8');
const clean = checkPins('.', pins);
assert.ok(clean.ok, JSON.stringify(clean.errors));
assert.equal(clean.observations.length, 3);

// Each reusable workflow and the engine checkout alone on another commit: one pin that differs is red, older or newer.
const other = pins.latest.replace(/./g, (c) => (c === '0' ? '1' : '0'));
const dir = mkdtempSync(join(tmpdir(), 'pin-drift-'));
try {
  const file = join(dir, workflow);
  mkdirSync(dirname(file), { recursive: true });
  for (const prefix of ['basics.yml@', 'ci-fast.yml@', 'ref: ']) {
    const drift = source.replace(prefix + pins.latest, prefix + other);
    assert.notEqual(drift, source, `Missing pin after ${prefix}`);
    writeFileSync(file, drift);
    const result = checkPins(dir, pins);
    assert.equal(result.ok, false);
    assert.deepEqual(result.errors.map(error => error.code), ['unknown-pin']);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
