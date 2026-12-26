import { realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseStrictJson } from './canonical.js';
import { runConformanceSuite, type ConformanceSuite } from './conformance.js';
import {
  generateEd25519KeyPair,
  generateHs256Key,
  importEd25519PrivateKey,
  importEd25519PublicKey,
  importHs256Key,
} from './crypto.js';
import { createEnvelope, inspectEnvelope, serializeEnvelope, verifyEnvelope } from './envelope.js';
import { isGlintError } from './errors.js';
import { KeyRing } from './keyring.js';
import { MemoryReplayStore } from './replay.js';
import { GlintStreamVerifier } from './stream.js';
import type { GlintAlgorithm, GlintSigningKey, GlintVerificationKey } from './types.js';

const CLI_VERSION = '1.0.0';

interface ParsedArgs {
  readonly command: string | undefined;
  readonly flags: ReadonlyMap<string, string | boolean>;
  readonly positionals: readonly string[];
}

function parseCliArgs(argv: readonly string[]): ParsedArgs {
  const flags = new Map<string, string | boolean>();
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) {
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      flags.set('help', true);
    } else if (arg === '--version' || arg === '-v') {
      flags.set('version', true);
    } else if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags.set(arg.slice(2, eqIdx), arg.slice(eqIdx + 1));
      } else {
        const name = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags.set(name, next);
          i += 1;
        } else {
          flags.set(name, true);
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  const [command, ...rest] = positionals;
  return { command, flags, positionals: rest };
}

function getStringFlag(
  flags: ReadonlyMap<string, string | boolean>,
  name: string,
): string | undefined {
  const val = flags.get(name);
  return typeof val === 'string' ? val : undefined;
}

function getBoolFlag(flags: ReadonlyMap<string, string | boolean>, name: string): boolean {
  return flags.get(name) === true;
}

function parseAlg(value: string | undefined): GlintAlgorithm {
  const normalized = (value ?? 'ed25519').toLowerCase();
  if (normalized === 'hs256') {
    return 'HS256';
  }
  if (normalized === 'ed25519') {
    return 'Ed25519';
  }
  throw new Error(`Unsupported algorithm "${value ?? ''}". Use "hs256" or "ed25519".`);
}

async function readStdinText(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readInputText(filePath: string | undefined): Promise<string> {
  if (filePath !== undefined && filePath !== '-') {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- CLI explicitly reads user-specified path.
    return readFile(resolve(filePath), 'utf8');
  }
  return readStdinText();
}

async function loadKeyMaterial(keyFile: string | undefined, envVarName: string): Promise<string> {
  if (keyFile !== undefined) {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- CLI explicitly reads user-specified key file.
    return (await readFile(resolve(keyFile), 'utf8')).trim();
  }
  const fromEnv = process.env[envVarName];
  if (fromEnv !== undefined && fromEnv.trim().length > 0) {
    return fromEnv.trim();
  }
  throw new Error(`Missing key material. Set ${envVarName} or pass --key-file <path>.`);
}

function printHelp(): void {
  console.log(`glint v${CLI_VERSION} — Glint Protocol CLI

Usage:
  glint keygen [--alg ed25519|hs256] [--kid <id>]
  glint sign --alg <alg> --kid <id> --iss <issuer> --type <type> [--sub <sub>] [--exp <ms>] [--key-file <path>] [--data <json>]
  glint verify --alg <alg> --kid <id> [--iss <issuer>] [--type <type>] [--stream] [--require-closed] [--max-age-ms <ms|none>] [--key-file <path>] [file]
  glint inspect [file]
  glint conformance [--vectors <path>]

Environment variables (preferred over passing keys as arguments):
  GLINT_HS256_SECRET         Base64url 256-bit secret for HS256
  GLINT_ED25519_PRIVATE_KEY  Base64url PKCS8 Ed25519 private key for signing
  GLINT_ED25519_PUBLIC_KEY   Base64url SPKI Ed25519 public key for verification
  GLINT_KEY_ID               Default key identifier
`);
}

async function handleKeygen(flags: ReadonlyMap<string, string | boolean>): Promise<number> {
  const alg = parseAlg(getStringFlag(flags, 'alg'));
  const kid = getStringFlag(flags, 'kid') ?? `key_${Date.now().toString(36)}`;
  if (alg === 'HS256') {
    const generated = await generateHs256Key(kid);
    console.log(JSON.stringify({ alg, kid, secret: generated.secret }, null, 2));
    return 0;
  }
  const generated = await generateEd25519KeyPair(kid);
  console.log(
    JSON.stringify(
      {
        alg,
        kid,
        privateKeyPkcs8: generated.privateKeyPkcs8,
        publicKeySpki: generated.publicKeySpki,
      },
      null,
      2,
    ),
  );
  return 0;
}

async function handleSign(flags: ReadonlyMap<string, string | boolean>): Promise<number> {
  const alg = parseAlg(getStringFlag(flags, 'alg'));
  const kid = getStringFlag(flags, 'kid') ?? process.env['GLINT_KEY_ID'];
  const iss = getStringFlag(flags, 'iss');
  const type = getStringFlag(flags, 'type');
  if (kid === undefined || iss === undefined || type === undefined) {
    throw new Error('sign requires --kid (or GLINT_KEY_ID), --iss, and --type.');
  }

  const keyFile = getStringFlag(flags, 'key-file');
  let signingKey: GlintSigningKey;
  if (alg === 'HS256') {
    const secret = await loadKeyMaterial(keyFile, 'GLINT_HS256_SECRET');
    signingKey = (await importHs256Key(secret, kid)).signingKey;
  } else {
    const pkcs8 = await loadKeyMaterial(keyFile, 'GLINT_ED25519_PRIVATE_KEY');
    signingKey = await importEd25519PrivateKey(pkcs8, kid);
  }

  const rawData = getStringFlag(flags, 'data') ?? (await readStdinText());
  const data = parseStrictJson(rawData);
  const sub = getStringFlag(flags, 'sub');
  const expStr = getStringFlag(flags, 'exp');
  const exp = expStr !== undefined ? Number(expStr) : undefined;
  const id = getStringFlag(flags, 'id');

  const createOpts: Parameters<typeof createEnvelope>[0] = {
    type,
    iss,
    data,
    key: signingKey,
    ...(id !== undefined ? { id } : {}),
    ...(sub !== undefined ? { sub } : {}),
    ...(exp !== undefined ? { exp } : {}),
  };

  const envelope = await createEnvelope(createOpts);
  console.log(serializeEnvelope(envelope));
  return 0;
}

async function handleVerify(
  flags: ReadonlyMap<string, string | boolean>,
  positionals: readonly string[],
): Promise<number> {
  const alg = parseAlg(getStringFlag(flags, 'alg'));
  const kid = getStringFlag(flags, 'kid') ?? process.env['GLINT_KEY_ID'];
  if (kid === undefined) {
    throw new Error('verify requires --kid (or GLINT_KEY_ID).');
  }

  const keyFile = getStringFlag(flags, 'key-file');
  let verificationKey: GlintVerificationKey;
  if (alg === 'HS256') {
    const secret = await loadKeyMaterial(keyFile, 'GLINT_HS256_SECRET');
    verificationKey = (await importHs256Key(secret, kid)).verificationKey;
  } else {
    const spki = await loadKeyMaterial(keyFile, 'GLINT_ED25519_PUBLIC_KEY');
    verificationKey = await importEd25519PublicKey(spki, kid);
  }

  const ring = new KeyRing([verificationKey]);
  const expectedIss = getStringFlag(flags, 'iss');
  const expectedType = getStringFlag(flags, 'type');
  const maxAgeFlag = getStringFlag(flags, 'max-age-ms');
  const maxAgeMs: number | null | undefined =
    maxAgeFlag === 'none' ? null : maxAgeFlag !== undefined ? Number(maxAgeFlag) : undefined;

  const content = await readInputText(positionals[0]);
  const isStream = getBoolFlag(flags, 'stream');
  const requireClosed = getBoolFlag(flags, 'require-closed');

  const baseVerifyOpts = {
    resolveKey: ring.asResolver(),
    algorithms: [alg] as readonly GlintAlgorithm[],
    replayStore: new MemoryReplayStore(),
    ...(expectedIss !== undefined ? { expectedIss } : {}),
    ...(expectedType !== undefined ? { expectedType } : {}),
    ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
  };

  if (isStream) {
    const verifier = new GlintStreamVerifier(baseVerifyOpts);
    const lines = content
      .split(/\r?\n/u)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    let count = 0;
    let finalDigest = '';
    for (const line of lines) {
      const verified = await verifier.verifyFrame(line);
      count += 1;
      finalDigest = verified.digest;
    }
    if (requireClosed) {
      verifier.assertClosed();
    }
    console.log(
      JSON.stringify(
        {
          verified: true,
          mode: 'stream',
          sid: verifier.streamId ?? null,
          frames: count,
          closed: verifier.isClosed,
          finalDigest,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  const verified = await verifyEnvelope(content.trim(), baseVerifyOpts);
  console.log(
    JSON.stringify(
      {
        verified: true,
        digest: verified.digest,
        envelope: verified.envelope,
      },
      null,
      2,
    ),
  );
  return 0;
}

async function handleInspect(positionals: readonly string[]): Promise<number> {
  const content = (await readInputText(positionals[0])).trim();
  const inspected = await inspectEnvelope(content);
  console.log(JSON.stringify(inspected, null, 2));
  return 0;
}

async function handleConformance(flags: ReadonlyMap<string, string | boolean>): Promise<number> {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const defaultPath = resolve(currentDir, '..', 'conformance', 'vectors.json');
  const vectorsPath = resolve(getStringFlag(flags, 'vectors') ?? defaultPath);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- CLI loads official or user-specified vector JSON.
  const raw = await readFile(vectorsPath, 'utf8');
  const suite = JSON.parse(raw) as ConformanceSuite;
  const report = await runConformanceSuite(suite);
  console.log(JSON.stringify(report, null, 2));
  return report.passed ? 0 : 1;
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const { command, flags, positionals } = parseCliArgs(argv);

  if (getBoolFlag(flags, 'version')) {
    console.log(CLI_VERSION);
    return 0;
  }
  if (getBoolFlag(flags, 'help') || command === undefined || command === 'help') {
    printHelp();
    return 0;
  }

  try {
    switch (command) {
      case 'keygen':
        return await handleKeygen(flags);
      case 'sign':
        return await handleSign(flags);
      case 'verify':
        return await handleVerify(flags, positionals);
      case 'inspect':
        return await handleInspect(positionals);
      case 'conformance':
        return await handleConformance(flags);
      default:
        console.error(`Unknown command "${command}". Run "glint --help" for usage.`);
        return 2;
    }
  } catch (err) {
    if (isGlintError(err)) {
      console.error(JSON.stringify({ verified: false, error: err.toJSON() }));
      return 1;
    }
    const message = err instanceof Error ? err.message : 'Unexpected error';
    console.error(JSON.stringify({ verified: false, error: { message } }));
    return 1;
  }
}

function isInvokedDirectly(): boolean {
  if (process.argv[1] === undefined) {
    return false;
  }
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Compares Node entrypoint path to detect direct CLI execution.
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isInvokedDirectly()) {
  const code = await runCli(process.argv.slice(2));
  process.exitCode = code;
}
