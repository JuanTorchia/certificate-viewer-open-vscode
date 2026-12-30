// Check the matching APIs used by ESLint, Mocha and VSCE plus the advisory fixes.
const { readdirSync } = require('node:fs');
const { resolve } = require('node:path');
const { spawnSync } = require('node:child_process');
const entries = readdirSync('node_modules/.pnpm').filter(name => /^minimatch@11\.0\.\d+(?:_|$)/.test(name));
if (entries.length === 0) throw new Error('Review the minimatch security floor after dependency changes');
const vulnerable = entries.filter(name => Number(/^minimatch@11\.0\.(\d+)/.exec(name)[1]) < 25);
if (vulnerable.length > 0) throw new Error(`Vulnerable minimatch versions installed: ${vulnerable.join(', ')}`);
for (const entry of entries) {
  const location = resolve('node_modules/.pnpm', entry, 'node_modules/minimatch');
  for (const format of ['commonjs', 'esm']) {
    const file = resolve(location, 'dist', format, 'index.js');
    const child = spawnSync(process.execPath, ['--max-old-space-size=128', '-e', `
    const assert = require('node:assert/strict');
    const { pathToFileURL } = require('node:url');
    (async () => {
      const { Minimatch, escape, minimatch } = await import(pathToFileURL(${JSON.stringify(file)}).href);
      const pattern = Array(30).fill('**/../a/b').join('/');
      assert.throws(
        () => new Minimatch(pattern, { optimizationLevel: 2, braceExpandMax: 64 }),
        /too many patterns/
      );
      const large = new Minimatch('{x,*}/{0..999}', { optimizationLevel: 2 });
      assert.equal(large.match('y/999'), true);
      assert.equal(large.match('.y/5'), false);
      assert.equal(minimatch('/etc/.haproxy.cfg', '**/*.{cfg,conf}', { dot: true }), true);
      const escapedNegation = new Minimatch(escape('!secret.txt'));
      assert.equal(escapedNegation.match('!secret.txt'), true);
      assert.equal(escapedNegation.match('passwd'), false);
      const escapedComment = new Minimatch(escape('#notes.md'));
      assert.equal(escapedComment.match('#notes.md'), true);
    })().catch(error => { console.error(error); process.exitCode = 1; });
    `], { timeout: 5000, maxBuffer: 16 * 1024, encoding: 'utf8' });
    if (child.error || child.status !== 0) throw new Error(`${entry} ${format}: ${child.error || child.stderr}`);
  }
}
console.log('Verified minimatch CommonJS/ESM matching APIs and advisory fixes');
