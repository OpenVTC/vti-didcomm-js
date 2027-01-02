// The package must hold what the source builds to, not what an earlier build left behind.
import { execFileSync } from 'node:child_process';
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const root = fileURLToPath(new URL('..', import.meta.url));

/** Every file below `dir`, by its path there. */
const filesIn = (dir) =>
  Object.fromEntries(
    readdirSync(dir, { recursive: true, encoding: 'utf8' })
      .sort()
      .filter((name) => statSync(join(dir, name)).isFile())
      .map((name) => [name, readFileSync(join(dir, name), 'utf8')]),
  );

test('packs exactly the source and the types it builds to', () => {
  const work = mkdtempSync(join(tmpdir(), 'vti-didcomm-js-pack-'));
  try {
    const copy = join(work, 'copy');
    mkdirSync(join(copy, 'types'), { recursive: true });
    for (const name of ['package.json', 'tsconfig.types.json', 'src']) {
      cpSync(join(root, name), join(copy, name), { recursive: true });
    }
    symlinkSync(join(root, 'node_modules'), join(copy, 'node_modules'), 'dir');
    writeFileSync(join(copy, 'types', 'index.d.ts'), '// outdated\n');
    writeFileSync(join(copy, 'types', 'removed.d.ts'), '// outdated\n');

    const run = (command, args) => execFileSync(command, args, { cwd: copy, stdio: 'pipe' });
    run('npm', ['pack', '--offline', '--pack-destination', work]);
    const manifest = readFileSync(join(root, 'package.json'), 'utf8');
    const { version } = JSON.parse(manifest);
    run('tar', ['-xzf', join(work, `openvtc-vti-didcomm-js-${version}.tgz`), '-C', work]);

    const tsc = join('node_modules', 'typescript', 'bin', 'tsc');
    run(process.execPath, [tsc, '-p', 'tsconfig.types.json', '--outDir', 'built']);

    const packed = join(work, 'package');
    const built = filesIn(join(copy, 'built'));
    assert.ok(built['index.d.ts']);
    assert.deepEqual(filesIn(join(packed, 'types')), built);
    assert.deepEqual(filesIn(join(packed, 'src')), filesIn(join(root, 'src')));
    assert.equal(readFileSync(join(packed, 'package.json'), 'utf8'), manifest);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
