// The package must hold what the source builds to, not what an earlier build left behind.
import { execFileSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const root = fileURLToPath(new URL('..', import.meta.url));

test('packs fresh types, and none an earlier build left behind', () => {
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

    execFileSync('npm', ['pack', '--offline', '--pack-destination', work], {
      cwd: copy,
      stdio: 'pipe',
    });
    const { version } = JSON.parse(readFileSync(join(copy, 'package.json'), 'utf8'));
    execFileSync('tar', ['-xzf', join(work, `openvtc-vti-didcomm-js-${version}.tgz`), '-C', work]);

    const packed = join(work, 'package', 'types');
    assert.doesNotMatch(readFileSync(join(packed, 'index.d.ts'), 'utf8'), /outdated/);
    assert.equal(existsSync(join(packed, 'removed.d.ts')), false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
