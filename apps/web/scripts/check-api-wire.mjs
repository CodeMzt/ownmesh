// Compile real ASGI exchanges against the checked-in admin types entirely in memory.
// Neither compiler messages nor child output may reach logs (even on failures).
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import ts from 'typescript';

function capture() {
  const venv = resolve('../../services/control-plane/.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  const python = process.env.OWNMESH_CONTROL_PYTHON || (existsSync(venv) ? venv : 'python');
  const result = spawnSync(python, ['scripts/traffic-fixture.py', '--api-wire'], {
    input: randomBytes(32).toString('hex') + '\n',
    encoding: 'utf8',
    timeout: 60_000,
    windowsHide: true,
  });
  if (result.status !== 0) {
    console.error('ASGI fixture failed. Set OWNMESH_CONTROL_PYTHON to Python 3.12 with the control-plane dev dependencies.');
    return null;
  }
  return JSON.parse(result.stdout);
}

function check(samples) {
  const lines = ['import type { paths } from "./generated";'];
  let requests = 0;
  for (const sample of samples) {
    const operation = `paths[${JSON.stringify(sample.path)}][${JSON.stringify(sample.method)}]`;
    if (sample.write) {
      lines.push(`(${JSON.stringify(sample.requestHeaders)}) satisfies ${operation}["parameters"]["header"];`);
      if (sample.replay) lines.push(`("true") satisfies ${operation}["responses"][${sample.status}]["headers"]["Idempotent-Replayed"];`);
    }
    if (sample.body !== null) {
      lines.push(`(${JSON.stringify(sample.body)}) satisfies ${operation}["requestBody"]["content"]["application/json"];`);
      requests++;
    }
    const key = sample.status < 400 ? sample.status : '"default"';
    lines.push(`(${JSON.stringify(sample.result)}) satisfies ${operation}["responses"][${key}]["content"][${JSON.stringify(sample.mediaType)}];`);
  }
  if (requests === 0 || samples.length === 0) throw new Error('Empty sample set');
  lines.push(
    '// @ts-expect-error Creating a device requires an idempotency key.',
    '({ Origin: "https://admin.example.test" }) satisfies paths["/api/v1/devices"]["post"]["parameters"]["header"];',
    '// @ts-expect-error Device actions require an idempotency key.',
    '({ Origin: "https://admin.example.test" }) satisfies paths["/api/v1/devices/{device}/actions"]["post"]["parameters"]["header"];',
    '// @ts-expect-error Deleting a device requires an idempotency key.',
    '({ Origin: "https://admin.example.test" }) satisfies paths["/api/v1/devices/{device}"]["delete"]["parameters"]["header"];',
    '// @ts-expect-error A revoke action needs confirmation.',
    '({ action: "revoke" }) satisfies paths["/api/v1/devices/{device}/actions"]["post"]["requestBody"]["content"]["application/json"];',
    '// @ts-expect-error A successful session lookup has a boolean authenticated flag.',
    '("yes") satisfies paths["/api/v1/session"]["get"]["responses"][200]["content"]["application/json"]["authenticated"];',
  );
  const options = {
    noEmit: true, strict: true, skipLibCheck: true, types: [],
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
  };
  const virtual = resolve('src/api/wire-samples.ts');
  const host = ts.createCompilerHost(options);
  const read = host.getSourceFile.bind(host);
  host.getSourceFile = (name, version, ...args) => resolve(name) === virtual
    ? ts.createSourceFile(name, lines.join('\n'), version)
    : read(name, version, ...args);
  const program = ts.createProgram([virtual], options, host);
  const errors = ts.getPreEmitDiagnostics(program);
  if (errors.length) {
    for (const error of errors.slice(0, 8)) {
      const line = error.file?.getLineAndCharacterOfPosition(error.start ?? 0).line;
      console.error(`Generated API type mismatch TS${error.code}, sample line ${line == null ? '?' : line + 1}`);
    }
    process.exitCode = 1;
    return;
  }
  console.log(`Verified ${requests} request bodies, ${samples.length} responses, ${samples.filter(s => s.replay).length} replays and 5 negative type checks.`);
}

try {
  const samples = capture();
  if (samples) check(samples);
  else process.exitCode = 1;
} catch {
  console.error('API wire type check failed. Fixture contents suppressed.');
  process.exitCode = 1;
}
