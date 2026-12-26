import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/cli.js';
import { generateEd25519KeyPair, GlintStreamWriter } from '../src/index.js';

describe('glint CLI', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('generates keys, signs, inspects, and verifies envelopes and streams end-to-end', async () => {
    const workdir = await mkdtemp(join(tmpdir(), 'glint-cli-'));
    try {
      const stdout: string[] = [];
      vi.spyOn(console, 'log').mockImplementation((msg: unknown) => {
        stdout.push(String(msg));
      });
      const stderr: string[] = [];
      vi.spyOn(console, 'error').mockImplementation((msg: unknown) => {
        stderr.push(String(msg));
      });

      expect(await runCli(['--version'])).toBe(0);
      expect(await runCli(['--help'])).toBe(0);

      stdout.length = 0;
      expect(await runCli(['keygen', '--alg', 'hs256', '--kid', 'cli-hs'])).toBe(0);
      const generated = JSON.parse(stdout[0] ?? '{}') as { secret: string; kid: string };
      expect(generated.kid).toBe('cli-hs');

      const secretFile = join(workdir, 'hs.key');
      await writeFile(secretFile, generated.secret, 'utf8');

      stdout.length = 0;
      expect(
        await runCli([
          'sign',
          '--alg',
          'hs256',
          '--kid',
          'cli-hs',
          '--iss',
          'https://cli.test',
          '--type',
          'cli.event',
          '--key-file',
          secretFile,
          '--data',
          '{"ok":true}',
        ]),
      ).toBe(0);
      const envelopeLine = stdout[0] ?? '';
      const envFile = join(workdir, 'env.json');
      await writeFile(envFile, envelopeLine, 'utf8');

      stdout.length = 0;
      expect(await runCli(['inspect', envFile])).toBe(0);
      const inspected = JSON.parse(stdout[0] ?? '{}') as { verified: boolean; kid: string };
      expect(inspected.verified).toBe(false);
      expect(inspected.kid).toBe('cli-hs');

      stdout.length = 0;
      expect(
        await runCli([
          'verify',
          '--alg',
          'hs256',
          '--kid',
          'cli-hs',
          '--iss',
          'https://cli.test',
          '--key-file',
          secretFile,
          envFile,
        ]),
      ).toBe(0);
      const verified = JSON.parse(stdout[0] ?? '{}') as { verified: boolean };
      expect(verified.verified).toBe(true);

      // Stream verification via CLI with Ed25519.
      const ed = await generateEd25519KeyPair('cli-ed');
      const pubFile = join(workdir, 'ed.pub');
      await writeFile(pubFile, ed.publicKeySpki, 'utf8');
      const writer = new GlintStreamWriter({ iss: 'https://cli.test', key: ed.signingKey });
      const f0 = await writer.emit('chunk', { n: 0 });
      const end = await writer.close();
      const streamFile = join(workdir, 'stream.ndjson');
      await writeFile(streamFile, `${f0.line}${end.line}`, 'utf8');

      stdout.length = 0;
      expect(
        await runCli([
          'verify',
          '--alg',
          'ed25519',
          '--kid',
          'cli-ed',
          '--stream',
          '--require-closed',
          '--key-file',
          pubFile,
          streamFile,
        ]),
      ).toBe(0);
      const streamReport = JSON.parse(stdout[0] ?? '{}') as {
        verified: boolean;
        frames: number;
        closed: boolean;
      };
      expect(streamReport.verified).toBe(true);
      expect(streamReport.frames).toBe(2);
      expect(streamReport.closed).toBe(true);

      // Official conformance command via CLI.
      stdout.length = 0;
      expect(await runCli(['conformance'])).toBe(0);
      const confReport = JSON.parse(stdout[0] ?? '{}') as { passed: boolean };
      expect(confReport.passed).toBe(true);

      // Unknown command returns exit code 2.
      expect(await runCli(['bogus'])).toBe(2);
      expect(stderr.length).toBeGreaterThan(0);

      // Ed25519 keygen + sign + verify + failure paths.
      stdout.length = 0;
      expect(await runCli(['keygen', '--alg=ed25519', '--kid=ed-cli'])).toBe(0);
      const edGen = JSON.parse(stdout[0] ?? '{}') as {
        privateKeyPkcs8: string;
        publicKeySpki: string;
      };
      const privFile = join(workdir, 'ed.priv');
      const edPubFile = join(workdir, 'ed2.pub');
      await writeFile(privFile, edGen.privateKeyPkcs8, 'utf8');
      await writeFile(edPubFile, edGen.publicKeySpki, 'utf8');

      stdout.length = 0;
      expect(
        await runCli([
          'sign',
          '--alg',
          'ed25519',
          '--kid',
          'ed-cli',
          '--iss',
          'https://ed.test',
          '--type',
          'ed.event',
          '--sub',
          'sub-1',
          '--key-file',
          privFile,
          '--data',
          '{"n":42}',
        ]),
      ).toBe(0);
      const edEnvFile = join(workdir, 'ed-env.json');
      await writeFile(edEnvFile, stdout[0] ?? '', 'utf8');

      stdout.length = 0;
      expect(
        await runCli([
          'verify',
          '--alg',
          'ed25519',
          '--kid',
          'ed-cli',
          '--max-age-ms',
          'none',
          '--key-file',
          edPubFile,
          edEnvFile,
        ]),
      ).toBe(0);

      // Missing required flags and invalid verification should return exit code 1.
      expect(await runCli(['sign', '--alg', 'hs256'])).toBe(1);
      expect(await runCli(['verify', '--alg', 'hs256'])).toBe(1);
      expect(await runCli(['keygen', '--alg', 'md5'])).toBe(1);
      expect(
        await runCli([
          'verify',
          '--alg',
          'hs256',
          '--kid',
          'cli-hs',
          '--key-file',
          secretFile,
          edEnvFile,
        ]),
      ).toBe(1);
    } finally {
      await rm(workdir, { recursive: true, force: true });
    }
  });
});
