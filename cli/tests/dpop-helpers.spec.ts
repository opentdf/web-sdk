// cli/tests/dpop-helpers.spec.ts
import { expect } from '@esm-bundle/chai';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  assertRequestBinding,
  generateEphemeralDPoPKeyPair,
  loadDPoPKeyPairFromPem,
  resolveDPoPFromArgs,
} from '../src/dpop-helpers.js';

describe('generateEphemeralDPoPKeyPair', function () {
  it('generates ES256 (ec:secp256r1) key pair', async function () {
    const kp = await generateEphemeralDPoPKeyPair('ES256');
    expect(kp.publicKey.algorithm).to.equal('ec:secp256r1');
  });

  it('generates ES384 (ec:secp384r1) key pair', async function () {
    const kp = await generateEphemeralDPoPKeyPair('ES384');
    expect(kp.publicKey.algorithm).to.equal('ec:secp384r1');
  });

  it('generates ES512 (ec:secp521r1) key pair', async function () {
    const kp = await generateEphemeralDPoPKeyPair('ES512');
    expect(kp.publicKey.algorithm).to.equal('ec:secp521r1');
  });

  it('generates RS256 (rsa:2048) key pair', async function () {
    this.timeout(15_000);
    const kp = await generateEphemeralDPoPKeyPair('RS256');
    expect(kp.publicKey.algorithm).to.equal('rsa:2048');
  });

  it('throws on unknown algorithm', async function () {
    try {
      await generateEphemeralDPoPKeyPair('HS256');
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Unsupported DPoP algorithm');
    }
  });

  for (const alg of ['RS384', 'RS512']) {
    it(`rejects ${alg} (unsupported; not silently downgraded to RS256)`, async function () {
      try {
        await generateEphemeralDPoPKeyPair(alg);
        expect.fail('should have thrown');
      } catch (err) {
        expect((err as Error).message).to.include('Unsupported DPoP algorithm');
      }
    });
  }
});

function ecPrivatePem(curve: 'prime256v1' | 'secp384r1' | 'secp521r1'): string {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: curve });
  return privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
}

function rsaPrivatePem(modulusLength = 2048): string {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength });
  return privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
}

describe('loadDPoPKeyPairFromPem', function () {
  let tmpDir: string;

  before(async function () {
    tmpDir = await mkdtemp(join(tmpdir(), 'dpop-helpers-test-'));
  });

  after(async function () {
    await rm(tmpDir, { recursive: true, force: true });
  });

  async function writeTmp(name: string, contents: string): Promise<string> {
    const path = join(tmpDir, name);
    await writeFile(path, contents);
    return path;
  }

  it('loads a P-256 PEM into an ec:secp256r1 key pair', async function () {
    const path = await writeTmp('p256.pem', ecPrivatePem('prime256v1'));
    const kp = await loadDPoPKeyPairFromPem(path);
    expect(kp.publicKey.algorithm).to.equal('ec:secp256r1');
  });

  it('loads a P-384 PEM into an ec:secp384r1 key pair', async function () {
    const path = await writeTmp('p384.pem', ecPrivatePem('secp384r1'));
    const kp = await loadDPoPKeyPairFromPem(path);
    expect(kp.publicKey.algorithm).to.equal('ec:secp384r1');
  });

  it('loads a P-521 PEM into an ec:secp521r1 key pair', async function () {
    const path = await writeTmp('p521.pem', ecPrivatePem('secp521r1'));
    const kp = await loadDPoPKeyPairFromPem(path);
    expect(kp.publicKey.algorithm).to.equal('ec:secp521r1');
  });

  it('loads an RSA-2048 PEM into an rsa:2048 key pair', async function () {
    this.timeout(15_000);
    const path = await writeTmp('rsa.pem', rsaPrivatePem());
    const kp = await loadDPoPKeyPairFromPem(path);
    expect(kp.publicKey.algorithm).to.equal('rsa:2048');
  });

  it('throws CLIError when the file cannot be read', async function () {
    try {
      await loadDPoPKeyPairFromPem(join(tmpDir, 'does-not-exist.pem'));
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Cannot read DPoP key file');
    }
  });

  it('throws CLIError when the PEM body is not valid base64', async function () {
    const path = await writeTmp(
      'corrupt.pem',
      '-----BEGIN PRIVATE KEY-----\n!!!not-base64!!!\n-----END PRIVATE KEY-----'
    );
    try {
      await loadDPoPKeyPairFromPem(path);
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Cannot decode DPoP key file as PEM/base64');
    }
  });

  it('throws CLIError when the bytes are not a recognized key type', async function () {
    // Valid base64 but the decoded bytes are not a PKCS8 EC or RSA key.
    const path = await writeTmp(
      'garbage.pem',
      '-----BEGIN PRIVATE KEY-----\nQUJDREVGR0g=\n-----END PRIVATE KEY-----'
    );
    try {
      await loadDPoPKeyPairFromPem(path);
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Cannot parse DPoP key from');
    }
  });

  it('rejects a SEC1 EC key (requires PKCS#8)', async function () {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const sec1Pem = privateKey.export({ format: 'pem', type: 'sec1' }).toString();
    const path = await writeTmp('sec1.pem', sec1Pem);
    try {
      await loadDPoPKeyPairFromPem(path);
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Cannot parse DPoP key from');
    }
  });

  it('rejects an unsupported key type (Ed25519 PKCS#8)', async function () {
    const { privateKey } = generateKeyPairSync('ed25519');
    const edPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const path = await writeTmp('ed25519.pem', edPem);
    try {
      await loadDPoPKeyPairFromPem(path);
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Cannot parse DPoP key from');
    }
  });

  it('rejects an undersized RSA key (RSA-1024 PKCS#8)', async function () {
    this.timeout(15_000);
    const path = await writeTmp('rsa1024.pem', rsaPrivatePem(1024));
    try {
      await loadDPoPKeyPairFromPem(path);
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Cannot parse DPoP key from');
    }
  });
});

describe('resolveDPoPFromArgs', function () {
  let tmpDir: string;

  before(async function () {
    tmpDir = await mkdtemp(join(tmpdir(), 'dpop-args-test-'));
  });

  after(async function () {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it('returns disabled when no DPoP flag is set', async function () {
    const result = await resolveDPoPFromArgs({});
    expect(result.dpopEnabled).to.be.false;
    expect(result.dpopKeyPair).to.be.undefined;
  });

  it('defaults to an ES256 ephemeral key for --dpop', async function () {
    const result = await resolveDPoPFromArgs({ dpop: true });
    expect(result.dpopEnabled).to.be.true;
    expect(result.dpopKeyPair?.publicKey.algorithm).to.equal('ec:secp256r1');
  });

  it('stays disabled for --no-dpop', async function () {
    const result = await resolveDPoPFromArgs({ dpop: false });
    expect(result.dpopEnabled).to.be.false;
    expect(result.dpopKeyPair).to.be.undefined;
  });

  it('honours --dpop-alg=ES384, with or without --dpop', async function () {
    for (const argv of [{ dpopAlg: 'ES384' }, { dpop: true, dpopAlg: 'ES384' }]) {
      const result = await resolveDPoPFromArgs(argv);
      expect(result.dpopEnabled).to.be.true;
      expect(result.dpopKeyPair?.publicKey.algorithm).to.equal('ec:secp384r1');
    }
  });

  it('enables DPoP from --dpopKey alone and infers its algorithm', async function () {
    const path = join(tmpDir, 'args-key.pem');
    await writeFile(path, ecPrivatePem('secp384r1'));
    for (const argv of [{ dpopKey: path }, { dpop: true, dpopKey: path }]) {
      const result = await resolveDPoPFromArgs(argv);
      expect(result.dpopEnabled).to.be.true;
      expect(result.dpopKeyPair?.publicKey.algorithm).to.equal('ec:secp384r1');
    }
  });

  it('accepts an explicit --dpop-alg that matches the key file', async function () {
    const p384Path = join(tmpDir, 'args-match.pem');
    await writeFile(p384Path, ecPrivatePem('secp384r1'));
    const result = await resolveDPoPFromArgs({ dpopAlg: 'ES384', dpopKey: p384Path });
    expect(result.dpopEnabled).to.be.true;
    expect(result.dpopKeyPair?.publicKey.algorithm).to.equal('ec:secp384r1');
  });

  it('propagates the CLIError for an invalid algorithm', async function () {
    try {
      await resolveDPoPFromArgs({ dpopAlg: 'INVALID' });
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('Unsupported DPoP algorithm');
    }
  });

  it('errors when --dpop-alg conflicts with --dpopKey', async function () {
    const path = join(tmpDir, 'args-conflict.pem');
    await writeFile(path, ecPrivatePem('secp384r1'));
    try {
      await resolveDPoPFromArgs({ dpopAlg: 'ES256', dpopKey: path });
      expect.fail('should have thrown');
    } catch (err) {
      expect((err as Error).message).to.include('--dpop-alg=ES256 conflicts with the key');
    }
  });

  it('errors when --no-dpop is combined with --dpop-alg or --dpopKey', async function () {
    for (const argv of [
      { dpop: false, dpopAlg: 'ES256' },
      { dpop: false, dpopKey: 'unused.pem' },
    ]) {
      try {
        await resolveDPoPFromArgs(argv);
        expect.fail('should have thrown');
      } catch (err) {
        expect((err as Error).message).to.include('--no-dpop conflicts');
      }
    }
  });
});

describe('assertRequestBinding', function () {
  const b64url = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const jwt = (payload: unknown) => `${b64url({ alg: 'none' })}.${b64url(payload)}.sig`;
  const bound = `DPoP ${jwt({ sub: 'u', cnf: { jkt: 'thumb' } })}`;
  const proof = jwt({ htm: 'POST', htu: '/kas.AccessService/Rewrap' });

  it('accepts a bound token with a DPoP proof', function () {
    assertRequestBinding({ headers: { Authorization: bound, DPoP: proof } }, true);
  });

  it('accepts a plain bearer token when DPoP is off', function () {
    assertRequestBinding({ headers: { authorization: `Bearer ${jwt({ sub: 'u' })}` } }, false);
  });

  it('fails when no authenticated request was recorded', function () {
    expect(() => assertRequestBinding(undefined, false)).to.throw('No authenticated request');
  });

  it('fails without an access token', function () {
    expect(() => assertRequestBinding({ headers: {} }, false)).to.throw('No access_token found');
  });

  it('fails when DPoP is on but the token is not bound', function () {
    const unbound = { Authorization: `DPoP ${jwt({ sub: 'u' })}`, DPoP: proof };
    expect(() => assertRequestBinding({ headers: unbound }, true)).to.throw('missing cnf.jkt');
  });

  it('fails when DPoP is on but no proof was sent', function () {
    expect(() => assertRequestBinding({ headers: { Authorization: bound } }, true)).to.throw(
      'no DPoP proof was sent'
    );
  });

  it('fails on duplicate DPoP or Authorization headers', function () {
    const twoProofs = { Authorization: bound, DPoP: proof, dpop: proof };
    expect(() => assertRequestBinding({ headers: twoProofs }, true)).to.throw(
      'Multiple dpop headers'
    );
    const twoTokens = { Authorization: bound, authorization: bound, DPoP: proof };
    expect(() => assertRequestBinding({ headers: twoTokens }, true)).to.throw(
      'Multiple authorization headers'
    );
  });
});
