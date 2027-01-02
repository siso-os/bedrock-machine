#!/usr/bin/env node
/**
 * Live component counter and dead-link gate for README.md.
 *
 * Modes:
 *   --write        Scan disk live and update delimited count blocks in README.md.
 *   --check        Fail non-zero on any stale count block or broken relative link in README.md.
 *   --json         Print the live computed inventory JSON without modifying files.
 *   --root <dir>   Override repository root (defaults to parent of .github/).
 *
 * Zero external dependencies — Node.js built-ins only.
 */

import { existsSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF_REAL_PATH = realpathSync(fileURLToPath(import.meta.url));
export const DEFAULT_ROOT = resolve(dirname(SELF_REAL_PATH), '..');

const IGNORED_DIRS = new Set(['.git', 'target', 'node_modules', '_archive', '__pycache__']);
const EXTERNAL_SCHEME_RE = /^(?:https?:|mailto:|tel:|data:)/i;
const MARKER_RE = /<!--\s*frontdoor-counts:(start|end)(?::([a-z0-9-]+))?\s*-->/g;

function readText(filePath) {
  return readFileSync(filePath, 'utf8');
}

function readJson(filePath) {
  return JSON.parse(readText(filePath));
}

function listFilesRecursive(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      listFilesRecursive(full, predicate, out);
    } else if (entry.isFile() && predicate(full, entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function countPythonTests(root) {
  const testsDir = join(root, 'tests');
  if (!existsSync(testsDir)) {
    return { testFiles: 0, total: 0, shared: 0, linuxOnly: 0, macosOnly: 0 };
  }
  const files = readdirSync(testsDir, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.startsWith('test_') && e.name.endsWith('.py'))
    .map((e) => join(testsDir, e.name))
    .sort();

  let total = 0;
  let linuxOnly = 0;
  let macosOnly = 0;

  for (const file of files) {
    const lines = readText(file).split(/\r?\n/);
    const scopeStack = []; // { indent, os }
    let pendingOs = null;
    let pendingIndent = null;
    let tripleQuote = null; // '"""' | "'''" | null

    for (const line of lines) {
      if (tripleQuote) {
        const closeIdx = line.indexOf(tripleQuote);
        if (closeIdx !== -1) tripleQuote = null;
        continue;
      }

      // Check if this line opens an unclosed triple-quoted string (outside comments/single-line strings)
      let inSingle = false;
      let inDouble = false;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line[i];
        const next3 = line.slice(i, i + 3);
        if (inSingle) {
          if (ch === '\\') i += 1;
          else if (ch === "'") inSingle = false;
        } else if (inDouble) {
          if (ch === '\\') i += 1;
          else if (ch === '"') inDouble = false;
        } else if (ch === '#') {
          break;
        } else if (next3 === '"""' || next3 === "'''") {
          const closeIdx = line.indexOf(next3, i + 3);
          if (closeIdx === -1) {
            tripleQuote = next3;
            break;
          }
          i = closeIdx + 2;
        } else if (ch === "'") {
          inSingle = true;
        } else if (ch === '"') {
          inDouble = true;
        }
      }

      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = line.length - line.trimStart().length;

      while (scopeStack.length > 0 && indent <= scopeStack[scopeStack.length - 1].indent) {
        scopeStack.pop();
      }
      if (pendingIndent !== null && indent !== pendingIndent) {
        pendingOs = null;
        pendingIndent = null;
      }

      const decMatch = /^@(?:[A-Za-z_][A-Za-z0-9_]*\.)?(LINUX|MAC)\b/.exec(trimmed);
      if (decMatch) {
        pendingOs = decMatch[1];
        pendingIndent = indent;
        continue;
      }
      if (trimmed.startsWith('@')) {
        if (pendingIndent === null) pendingIndent = indent;
        continue;
      }

      const inheritedOs = scopeStack.length > 0 ? scopeStack[scopeStack.length - 1].os : null;
      const effectiveOs = pendingOs || inheritedOs;

      if (/^class\s+[A-Za-z_][A-Za-z0-9_]*\b/.test(trimmed)) {
        scopeStack.push({ indent, os: effectiveOs });
        pendingOs = null;
        pendingIndent = null;
        continue;
      }

      const defMatch = /^(?:async\s+)?def\s+(test_[A-Za-z0-9_]*)\s*\(/.exec(trimmed);
      if (defMatch) {
        total += 1;
        if (effectiveOs === 'LINUX') linuxOnly += 1;
        else if (effectiveOs === 'MAC') macosOnly += 1;
        scopeStack.push({ indent, os: effectiveOs });
        pendingOs = null;
        pendingIndent = null;
        continue;
      }

      if (/^(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*\s*\(/.test(trimmed)) {
        scopeStack.push({ indent, os: effectiveOs });
      }
      pendingOs = null;
      pendingIndent = null;
    }
  }

  return {
    testFiles: files.length,
    total,
    shared: total - linuxOnly - macosOnly,
    linuxOnly,
    macosOnly,
  };
}

function countTupleBlockItems(source, name) {
  const assignRe = new RegExp(`^${name}\\s*=\\s*\\(`, 'm');
  const match = assignRe.exec(source);
  if (!match) return 0;

  let i = match.index + match[0].length;
  let depth = 1;
  let items = 0;
  let inSingle = false;
  let inDouble = false;
  let inTripleSingle = false;
  let inTripleDouble = false;
  let inComment = false;

  while (i < source.length && depth > 0) {
    const ch = source[i];
    const next3 = source.slice(i, i + 3);

    if (inComment) {
      if (ch === '\n') inComment = false;
      i += 1;
      continue;
    }
    if (inTripleSingle) {
      if (next3 === "'''") {
        inTripleSingle = false;
        i += 3;
      } else {
        i += 1;
      }
      continue;
    }
    if (inTripleDouble) {
      if (next3 === '"""') {
        inTripleDouble = false;
        i += 3;
      } else {
        i += 1;
      }
      continue;
    }
    if (inSingle) {
      if (ch === '\\') {
        i += 2;
      } else {
        if (ch === "'") inSingle = false;
        i += 1;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 2;
      } else {
        if (ch === '"') inDouble = false;
        i += 1;
      }
      continue;
    }

    if (ch === '#') {
      inComment = true;
      i += 1;
      continue;
    }
    if (next3 === "'''") {
      inTripleSingle = true;
      i += 3;
      continue;
    }
    if (next3 === '"""') {
      inTripleDouble = true;
      i += 3;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      i += 1;
      continue;
    }

    if (ch === '(') {
      if (depth === 1) items += 1;
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
    }
    i += 1;
  }

  return items;
}

function countPlantedFaults(root) {
  const path = join(root, 'tests', 'test_planted_bugs.py');
  if (!existsSync(path)) {
    return { receiver: 0, enroll: 0, postgres: 0, agency: 0, total: 0 };
  }
  const source = readText(path);
  const receiver = countTupleBlockItems(source, 'BUGS');
  const enroll = countTupleBlockItems(source, 'ENROLL_BUGS');
  const postgres = countTupleBlockItems(source, 'PG_BUGS');
  const agency = countTupleBlockItems(source, 'AGENCY_BUGS');
  return { receiver, enroll, postgres, agency, total: receiver + enroll + postgres + agency };
}

function discoverRustCrates(root) {
  const manifests = listFilesRecursive(root, (_full, name) => name === 'Cargo.toml').sort();
  const crates = [];
  let totalTests = 0;

  for (const manifest of manifests) {
    const content = readText(manifest);
    const nameMatch = /^\s*name\s*=\s*"([^"]+)"/m.exec(content);
    const versionMatch = /^\s*version\s*=\s*"([^"]+)"/m.exec(content);
    const crateDir = dirname(manifest);
    const rsFiles = listFilesRecursive(crateDir, (_full, name) => name.endsWith('.rs'));
    let crateTests = 0;
    for (const rsFile of rsFiles) {
      const matches = readText(rsFile).match(/#\[test\]/g);
      if (matches) crateTests += matches.length;
    }
    totalTests += crateTests;
    crates.push({
      name: nameMatch ? nameMatch[1] : relative(root, crateDir),
      version: versionMatch ? versionMatch[1] : 'unknown',
      manifest: relative(root, manifest).replaceAll('\\', '/'),
      tests: crateTests,
    });
  }

  return { count: crates.length, tests: totalTests, crates };
}

function collectBedrockPin(root) {
  const wiringPath = join(root, 'wiring-gate.config.json');
  const wiring = readJson(wiringPath);
  const latest = wiring?.pins?.latest ?? '';
  const consumers = Array.isArray(wiring?.pins?.consumers) ? wiring.pins.consumers : [];
  const maxDrift = wiring?.pins?.max_drift ?? 0;

  let version = latest.slice(0, 12);
  const basicsPath = join(root, '.github', 'workflows', 'basics.yml');
  if (existsSync(basicsPath) && latest) {
    const basicsText = readText(basicsPath);
    const tagRe = new RegExp(`${latest}\\s+#\\s*(v[0-9]+\\.[0-9]+\\.[0-9]+[^\\s]*)`);
    const tagMatch = tagRe.exec(basicsText);
    if (tagMatch) version = tagMatch[1];
  }

  return {
    version,
    commit: latest,
    shortCommit: latest.slice(0, 12),
    maxDrift,
    consumers: consumers.length,
  };
}

export function collectCounts(root = DEFAULT_ROOT) {
  const resolvedRoot = resolve(root);
  const version = readText(join(resolvedRoot, 'VERSION')).trim();
  const layersDoc = readJson(join(resolvedRoot, 'layers.json'));
  const layerNames = Object.keys(layersDoc.layers || {});

  const binDir = join(resolvedRoot, 'bin');
  const binEntries = existsSync(binDir)
    ? readdirSync(binDir, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name).sort()
    : [];
  const binCommands = binEntries.filter((name) => !name.endsWith('.py'));
  const binScripts = binEntries.filter((name) => name.endsWith('.py')).map((name) => `bin/${name}`);

  const diskOsDir = join(resolvedRoot, 'core', 'disk_os');
  const coreCliModules = existsSync(diskOsDir)
    ? readdirSync(diskOsDir, { withFileTypes: true })
        .filter(
          (e) =>
            e.isDirectory() &&
            !['agency', 'release_receiver'].includes(e.name) && // counted as bin/agency and bin/siso-release-receive
            existsSync(join(diskOsDir, e.name, 'cli.py')),
        )
        .map((e) => e.name)
        .sort()
    : [];

  const corePythonFiles = listFilesRecursive(join(resolvedRoot, 'core'), (_f, name) => name.endsWith('.py')).sort();
  const nativeCFiles = listFilesRecursive(join(resolvedRoot, 'core', 'native'), (_f, name) => name.endsWith('.c')).sort();
  const opsDir = join(resolvedRoot, 'ops');
  const opsFiles = existsSync(opsDir)
    ? readdirSync(opsDir, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name).sort()
    : [];

  const githubDir = join(resolvedRoot, '.github');
  const githubScripts = existsSync(githubDir)
    ? readdirSync(githubDir, { withFileTypes: true })
        .filter((e) => e.isFile() && e.name.endsWith('.mjs'))
        .map((e) => `.github/${e.name}`)
        .sort()
    : [];

  const gateScripts = [...githubScripts, ...binScripts].sort();

  const bedrockCiDoc = readJson(join(resolvedRoot, 'bedrock-ci.json'));
  const clocks = Object.keys(bedrockCiDoc.clocks || {});
  const ciChecks = Array.isArray(bedrockCiDoc.checks) ? bedrockCiDoc.checks.map((c) => c.name) : [];

  const sourcesDoc = readJson(join(resolvedRoot, 'SOURCES.json'));
  const pinnedSources = Array.isArray(sourcesDoc.sources) ? sourcesDoc.sources.length : 0;

  const ecosystemPath = join(resolvedRoot, 'ECOSYSTEM.json');
  const ecosystemDoc = existsSync(ecosystemPath) ? readJson(ecosystemPath) : null;
  const benchmarksCount = Array.isArray(ecosystemDoc?.inspection?.benchmarks)
    ? ecosystemDoc.inspection.benchmarks.length
    : 0;

  const timingsPath = join(resolvedRoot, 'docs', 'receipts', 'machine-timings.json');
  const timingsDoc = existsSync(timingsPath) ? readJson(timingsPath) : null;

  const pythonTests = countPythonTests(resolvedRoot);
  const plantedFaults = countPlantedFaults(resolvedRoot);
  const rust = discoverRustCrates(resolvedRoot);
  const bedrockPin = collectBedrockPin(resolvedRoot);

  return {
    version,
    layers: {
      count: layerNames.length,
      names: layerNames,
    },
    commands: {
      bin: binCommands.length,
      binNames: binCommands,
      coreCli: coreCliModules.length,
      coreCliNames: coreCliModules,
      totalCapabilities: binCommands.length + coreCliModules.length,
    },
    code: {
      corePythonFiles: corePythonFiles.length,
      opsFiles: opsFiles.length,
      nativeCFiles: nativeCFiles.length,
    },
    rust,
    pythonTests,
    plantedFaults,
    gates: {
      scripts: gateScripts,
      scriptCount: gateScripts.length,
      clocks,
      clockCount: clocks.length,
      ciChecks,
      ciCheckCount: ciChecks.length,
      pinnedSources,
      benchmarksCount,
    },
    bedrockPin,
    ecosystem: {
      schema: ecosystemDoc?.inspection?.schema ?? 'siso.inspection/1',
      status: ecosystemDoc?.inspection?.status ?? 'unknown',
    },
    timings: timingsDoc
      ? {
          platform: timingsDoc.platform,
          python: timingsDoc.python,
          measurementsMs: timingsDoc.measurements_ms,
        }
      : null,
  };
}

export function renderBlock(blockName, counts) {
  if (blockName === 'default') {
    const { pythonTests, rust, plantedFaults, commands, code, gates, bedrockPin, timings } = counts;
    const crateSummary = rust.crates
      .map((c) => `[\`${c.name}\`](${c.manifest})`)
      .join(', ');
    const clockList = gates.clocks.map((c) => `\`${c}\``).join(' · ');
    const undoMs = timings?.measurementsMs?.quarantine_undo_ms;
    const timingSummary =
      timings && typeof undoMs === 'number'
        ? `**${gates.benchmarksCount}** sandbox benchmarks (\`${undoMs} ms\` quarantine undo on \`${timings.platform}\` / Python ${timings.python})`
        : `**${gates.benchmarksCount}** sandbox benchmarks`;

    return [
      `| Guarantee / Inventory | Live Measured Result | Contract / Bar | Machine-Readable Receipt |`,
      `|---|---|---|---|`,
      `| Automated Python test suite (Linux + macOS CI parity) | **${pythonTests.total}** tests across **${pythonTests.testFiles}** files (**${pythonTests.shared}** shared · **${pythonTests.linuxOnly}** Linux-only · **${pythonTests.macosOnly}** macOS-only) | \`0\` failed, \`0\` skipped (any skip fails CI) | [\`site-facts.json\`](site-facts.json) |`,
      `| Native helpers & Rust workspace crates | **${rust.count}** Rust crates (${crateSummary}, **${rust.tests}** \`#[test]\` cases) + **${code.nativeCFiles}** optional C11 helpers | Zero external crate deps; \`#![forbid(unsafe_code)]\` | [\`tests/test_rust_tools.py\`](tests/test_rust_tools.py) |`,
      `| Planted safety-bug proof (\`test_planted_bugs.py\`) | **${plantedFaults.total} / ${plantedFaults.total}** mutants caught (**${plantedFaults.receiver}** release-receiver · **${plantedFaults.enroll}** client-enroll · **${plantedFaults.postgres}** PostgreSQL · **${plantedFaults.agency}** agency client) | Every mutant fails its test; clean code passes | [\`tests/test_planted_bugs.py\`](tests/test_planted_bugs.py) |`,
      `| Shipped surface & kernel boundary fence | **${commands.bin}** \`bin/\` commands + **${commands.coreCli}** core module CLIs (**${commands.totalCapabilities}** capabilities) · **0** runtime deps · **0** coding-agent refs | Python 3.11+ stdlib only; **${counts.layers.count}**-layer [` + '`layers.json`' + `](layers.json) holds | [\`tests/test_boundary.py\`](tests/test_boundary.py) |`,
      `| Proof, gate & inspection scripts (3-clock CI) | **${gates.scriptCount}** gate/emitter scripts · **${gates.clockCount}** clocks (${clockList}) · **${gates.pinnedSources}** pinned upstream sources | Zero-drift Bedrock **${bedrockPin.version}** (\`${bedrockPin.shortCommit}\`, **${bedrockPin.consumers}** pin consumers, \`max_drift: ${bedrockPin.maxDrift}\`) | [\`bedrock-ci.json\`](bedrock-ci.json) · [\`wiring-gate.config.json\`](wiring-gate.config.json) |`,
      `| Power-cut crash recovery & outbound hold | Cut off at every disk write (\`CutDisk\` fault injection); restores or halts with \`OUTBOUND_PAUSED.json\` | Never overwrites post-flip writes; never double-sends | [\`docs/RELEASE-RECEIVER.md\`](docs/RELEASE-RECEIVER.md) |`,
      `| Sandbox timings (disposable tempdir, no host edits) | ${timingSummary} | Reproducible via \`bin/emit-site-facts.py --measure-timings\` | [\`docs/receipts/machine-timings.json\`](docs/receipts/machine-timings.json) |`,
    ].join('\n');
  }

  if (blockName === 'architecture') {
    const { commands, code, rust, pythonTests, plantedFaults } = counts;
    return [
      `| Folder | Role | Allowed Dependencies |`,
      `|---|---|---|`,
      `| [\`core/\`](core/disk_os) | **${code.corePythonFiles}** Python modules (\`core/disk_os\`, Ed25519 release receiver, PostgreSQL recovery & ERP switch), **${code.nativeCFiles}** optional C11 helpers & **${rust.count}** Rust crates (\`core/native\`) | None (Python stdlib / Rust \`std\` only) |`,
      `| [\`ops/\`](ops) | **${code.opsFiles}** single-purpose host tools (\`client_enroll.py\`, \`client_health.py\`, \`turn_scheduler.py\`, \`cpu_pool.py\`, \`vm_admit.py\`, \`can-move\`, \`timeout\`) | \`core/\` |`,
      `| [\`bin/\`](bin) | **${commands.bin}** CLI entrypoints + [\`check-repo.py\`](bin/check-repo.py) & deterministic [\`emit-site-facts.py\`](bin/emit-site-facts.py) | \`core/\`, \`ops/\` |`,
      `| [\`tests/\`](tests) | **${pythonTests.total}** Python tests across **${pythonTests.testFiles}** files, boundary gates, OS parity markers ([\`only_on.py\`](tests/only_on.py)), **${plantedFaults.total}** planted-bug proofs | \`core/\`, \`ops/\`, \`bin/\` |`,
      `| [\`docs/\`](docs) | [Architecture](docs/ARCHITECTURE.md), [Release Receiver](docs/RELEASE-RECEIVER.md), [Agency client](docs/AGENCY.md), [PostgreSQL](docs/POSTGRESQL.md), [ADR 0001](docs/decisions/0001-bedrock-machine-kernel.md), timing receipts | None |`,
      `| [\`_archive/\`](_archive/README.md) | Retired code | Forbidden — nothing may import it |`,
    ].join('\n');
  }

  if (blockName === 'bedrock-pin') {
    const { bedrockPin, gates } = counts;
    const clockList = gates.clocks.map((c) => `\`${c}\``).join(', ');
    return (
      `For the [Bedrock CI contract](bedrock-ci.json) (**${gates.clockCount}** clocks: ${clockList}; ` +
      `**${bedrockPin.consumers}** zero-drift pin consumers in [\`wiring-gate.config.json\`](wiring-gate.config.json)), ` +
      `check out [Bedrock ${bedrockPin.version}](https://github.com/siso-os/siso-ecosystem/tree/${bedrockPin.version}) ` +
      `(\`${bedrockPin.shortCommit}\`) at \`../bedrock\` and use Node 22.18+. Keep the compile cache outside the ${counts.layers.count} repository folders.`
    );
  }

  throw new Error(`unknown frontdoor-counts block: ${blockName}`);
}

export function updateReadmeContent(readmeText, counts) {
  const matches = [...readmeText.matchAll(MARKER_RE)];
  if (matches.length === 0) {
    throw new Error('README.md is missing <!-- frontdoor-counts:start --> ... <!-- frontdoor-counts:end --> markers');
  }

  let result = '';
  let cursor = 0;
  let seenDefault = false;
  const blocks = [];

  for (let i = 0; i < matches.length; i += 2) {
    const open = matches[i];
    const close = matches[i + 1];
    if (!open || open[1] !== 'start') {
      throw new Error(`unexpected frontdoor-counts marker at offset ${open?.index ?? cursor}`);
    }
    const openName = open[2] || 'default';
    if (!close || close[1] !== 'end' || (close[2] || 'default') !== openName) {
      throw new Error(`unclosed or mismatched frontdoor-counts block: ${openName}`);
    }
    if (openName === 'default') seenDefault = true;

    const startEnd = open.index + open[0].length;
    const closeStart = close.index;
    const currentBody = readmeText.slice(startEnd, closeStart);
    const rendered = `\n${renderBlock(openName, counts)}\n`;
    blocks.push({ name: openName, stale: currentBody !== rendered });

    result += readmeText.slice(cursor, startEnd) + rendered;
    cursor = closeStart;
  }

  result += readmeText.slice(cursor);

  if (!seenDefault) {
    throw new Error('README.md must contain the primary <!-- frontdoor-counts:start --> ... <!-- frontdoor-counts:end --> block');
  }

  return { content: result, blocks };
}

function stripMarkdownFormatting(text) {
  return text
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/`([^`]*)`/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/(\*\*|~~)(.*?)\1/g, '$2')
    .replace(/(^|[^\w])\*([^*]+)\*(?=[^\w]|$)/g, '$1$2');
}

export function githubSlug(heading) {
  return stripMarkdownFormatting(heading)
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N} _-]/gu, '')
    .replace(/ /g, '-');
}

function extractAnchors(markdownText) {
  const anchors = new Set();
  const seenCounts = new Map();
  let inFence = null;

  for (const line of markdownText.split(/\r?\n/)) {
    const fenceMatch = /^\s*(`{3,}|~{3,})/.exec(line);
    if (fenceMatch) {
      const marker = fenceMatch[1][0];
      if (!inFence) inFence = marker;
      else if (inFence === marker) inFence = null;
      continue;
    }
    if (inFence) continue;

    const headingMatch = /^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (headingMatch) {
      const base = githubSlug(headingMatch[1]);
      if (base) {
        const count = seenCounts.get(base) || 0;
        seenCounts.set(base, count + 1);
        anchors.add(count === 0 ? base : `${base}-${count}`);
      }
    }

    for (const idMatch of line.matchAll(/\b(?:id|name)\s*=\s*(?:"([^"]+)"|'([^']+)')/gi)) {
      const id = (idMatch[1] || idMatch[2] || '').trim().toLowerCase();
      if (id) anchors.add(id);
    }
  }

  return anchors;
}

function stripInlineCode(line) {
  return line.replace(/(`+)([\s\S]*?)\1/g, (m) => ' '.repeat(m.length));
}

function normalizeMarkdownDestination(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('<')) {
    const end = trimmed.indexOf('>');
    return end === -1 ? trimmed.slice(1) : trimmed.slice(1, end);
  }
  const spaceIdx = trimmed.search(/\s/);
  return spaceIdx === -1 ? trimmed : trimmed.slice(0, spaceIdx);
}

export function extractLinks(markdownText) {
  const links = [];
  const lines = markdownText.split(/\r?\n/);
  let inFence = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx];
    const lineNo = idx + 1;
    const fenceMatch = /^\s*(`{3,}|~{3,})/.exec(rawLine);
    if (fenceMatch) {
      const marker = fenceMatch[1][0];
      if (!inFence) inFence = marker;
      else if (inFence === marker) inFence = null;
      continue;
    }
    if (inFence) continue;

    const line = stripInlineCode(rawLine);

    // Markdown inline links and images: [text](dest) or ![alt](dest)
    for (const m of line.matchAll(/!?\[[^\]]*\]\(([^)]*)\)/g)) {
      const target = normalizeMarkdownDestination(m[1]);
      links.push({ line: lineNo, kind: 'markdown', target });
    }

    // Markdown reference link definitions: [label]: dest
    const refMatch = /^\s{0,3}\[[^\]]+\]:\s*(.+)$/.exec(line);
    if (refMatch) {
      const target = normalizeMarkdownDestination(refMatch[1]);
      links.push({ line: lineNo, kind: 'markdown-ref', target });
    }

    // HTML href / src / srcset attributes
    for (const tagMatch of line.matchAll(/<[a-zA-Z][^>]*>/g)) {
      const tag = tagMatch[0];
      for (const attr of tag.matchAll(/\b(href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
        const target = (attr[2] ?? attr[3] ?? '').trim();
        links.push({ line: lineNo, kind: `html-${attr[1].toLowerCase()}`, target });
      }
      for (const attr of tag.matchAll(/\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
        const rawSrcset = attr[1] ?? attr[2] ?? '';
        for (const item of rawSrcset.split(',')) {
          const urlPart = item.trim().split(/\s+/)[0] || '';
          if (urlPart) links.push({ line: lineNo, kind: 'html-srcset', target: urlPart });
        }
      }
    }
  }

  return links;
}

export function checkReadmeLinks(root = DEFAULT_ROOT, readmeRelPath = 'README.md') {
  const realRoot = realpathSync(resolve(root));
  const readmePath = resolve(realRoot, readmeRelPath);
  const readmeText = readText(readmePath);
  const anchorCache = new Map([[readmePath, extractAnchors(readmeText)]]);
  const errors = [];

  for (const link of extractLinks(readmeText)) {
    const target = link.target;
    if (!target) {
      errors.push(`${readmeRelPath}:${link.line}: empty ${link.kind} link target`);
      continue;
    }
    if (EXTERNAL_SCHEME_RE.test(target)) continue;

    const hashIdx = target.indexOf('#');
    const rawPathPart = hashIdx === -1 ? target : target.slice(0, hashIdx);
    const rawFragment = hashIdx === -1 ? null : target.slice(hashIdx + 1);
    const pathWithoutQuery = rawPathPart.split('?')[0];

    let decodedPath;
    let decodedFragment = null;
    try {
      decodedPath = decodeURIComponent(pathWithoutQuery);
      if (rawFragment !== null) decodedFragment = decodeURIComponent(rawFragment);
    } catch {
      errors.push(`${readmeRelPath}:${link.line}: malformed percent-encoding in ${link.kind} link '${target}'`);
      continue;
    }

    if (!decodedPath) {
      // Same-document anchor
      const anchors = anchorCache.get(readmePath);
      const frag = (decodedFragment || '').toLowerCase();
      if (!frag || !anchors.has(frag)) {
        errors.push(`${readmeRelPath}:${link.line}: broken anchor '#${decodedFragment ?? ''}' (${link.kind})`);
      }
      continue;
    }

    const candidate = resolve(dirname(readmePath), decodedPath);
    if (candidate !== realRoot && !candidate.startsWith(`${realRoot}/`) && !candidate.startsWith(`${realRoot}\\`)) {
      errors.push(`${readmeRelPath}:${link.line}: relative ${link.kind} link escapes repository root: '${target}'`);
      continue;
    }
    if (!existsSync(candidate)) {
      errors.push(`${readmeRelPath}:${link.line}: broken relative ${link.kind} link '${target}'`);
      continue;
    }

    const realCandidate = realpathSync(candidate);
    if (
      realCandidate !== realRoot &&
      !realCandidate.startsWith(`${realRoot}/`) &&
      !realCandidate.startsWith(`${realRoot}\\`)
    ) {
      errors.push(`${readmeRelPath}:${link.line}: symlink target escapes repository root: '${target}'`);
      continue;
    }

    if (decodedFragment && statSync(realCandidate).isFile() && extname(realCandidate).toLowerCase() === '.md') {
      if (!anchorCache.has(realCandidate)) {
        anchorCache.set(realCandidate, extractAnchors(readText(realCandidate)));
      }
      const targetAnchors = anchorCache.get(realCandidate);
      if (!targetAnchors.has(decodedFragment.toLowerCase())) {
        errors.push(
          `${readmeRelPath}:${link.line}: broken anchor '#${decodedFragment}' in '${decodedPath}' (${link.kind})`,
        );
      }
    }
  }

  return errors;
}

function parseArgs(argv) {
  let mode = null;
  let root = DEFAULT_ROOT;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--write' || arg === '--check' || arg === '--json') {
      if (mode) throw new Error(`conflicting mode flags: ${mode} and ${arg}`);
      mode = arg;
    } else if (arg === '--root') {
      if (i + 1 >= argv.length) throw new Error('--root requires a directory argument');
      root = resolve(argv[i + 1]);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      root = resolve(arg.slice('--root='.length));
    } else if (arg === '-h' || arg === '--help') {
      return { mode: '--help', root };
    } else {
      throw new Error(`unknown option: ${arg}`);
    }
  }

  if (!mode) throw new Error('specify one of --write, --check, or --json');
  return { mode, root };
}

export function main(argv = process.argv.slice(2)) {
  try {
    const { mode, root } = parseArgs(argv);
    if (mode === '--help') {
      process.stdout.write(
        'Usage: node .github/frontdoor-counts.mjs (--write | --check | --json) [--root <dir>]\n',
      );
      return 0;
    }

    const counts = collectCounts(root);
    if (mode === '--json') {
      process.stdout.write(`${JSON.stringify(counts, null, 2)}\n`);
      return 0;
    }

    const readmePath = join(root, 'README.md');
    const currentReadme = readText(readmePath);
    const { content: expectedReadme, blocks } = updateReadmeContent(currentReadme, counts);

    if (mode === '--write') {
      writeFileSync(readmePath, expectedReadme, 'utf8');
      const linkErrors = checkReadmeLinks(root);
      if (linkErrors.length > 0) {
        for (const err of linkErrors) process.stderr.write(`frontdoor-counts: ${err}\n`);
        return 1;
      }
      process.stdout.write(
        `frontdoor-counts: updated ${blocks.length} block(s) in README.md ` +
          `(tests=${counts.pythonTests.total}, crates=${counts.rust.count}, rustTests=${counts.rust.tests}, ` +
          `commands=${counts.commands.bin}, gates=${counts.gates.scriptCount}, bedrock=${counts.bedrockPin.version})\n`,
      );
      return 0;
    }

    // --check mode
    const errors = [];
    const staleBlocks = blocks.filter((b) => b.stale).map((b) => b.name);
    if (staleBlocks.length > 0 || currentReadme !== expectedReadme) {
      errors.push(
        `README.md count block(s) out of date (${staleBlocks.join(', ') || 'unknown'}). ` +
          `Run: node .github/frontdoor-counts.mjs --write`,
      );
    }
    errors.push(...checkReadmeLinks(root));

    if (errors.length > 0) {
      for (const err of errors) process.stderr.write(`frontdoor-counts: ${err}\n`);
      return 1;
    }

    process.stdout.write(
      `frontdoor-counts: README.md OK (${blocks.length} block(s), ` +
        `tests=${counts.pythonTests.total}, crates=${counts.rust.count}, rustTests=${counts.rust.tests}, ` +
        `commands=${counts.commands.bin}, gates=${counts.gates.scriptCount}, bedrock=${counts.bedrockPin.version}, 0 broken links)\n`,
    );
    return 0;
  } catch (err) {
    process.stderr.write(`frontdoor-counts: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

export function isDirectInvocation(argv = process.argv) {
  if (!argv[1]) return false;
  try {
    return realpathSync(argv[1]) === SELF_REAL_PATH;
  } catch {
    return false;
  }
}

if (isDirectInvocation()) {
  process.exitCode = main(process.argv.slice(2));
}
