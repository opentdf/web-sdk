import { expect } from 'chai';
import { Code, ConnectError } from '@connectrpc/connect';
import sinon from 'sinon';

import { MlKemWrapped, type KeyAccessObject } from '../../../tdf3/src/models/key-access.js';
import { fetchWrappedKey, PUBLIC_KEY_ALGORITHMS } from '../../../src/access.js';
import {
  handleRpcRewrapError,
  handleRpcRewrapErrorString,
} from '../../../src/access/access-rpc.js';
import type { AuthProvider, HttpRequest } from '../../../src/auth/auth.js';
import type { Policy } from '../../../tdf3/src/models/policy.js';
import { base64 } from '../../../src/encodings/index.js';
import {
  ConfigurationError,
  createRewrapBadRequestError,
  DecryptError,
  IntegrityError,
  InvalidFileError,
  NetworkError,
  PermissionDeniedError,
  ServiceError,
  UnauthenticatedError,
  UnsafeUrlError,
} from '../../../src/errors.js';
import type { CryptoService, PublicKey } from '../../../tdf3/src/crypto/declarations.js';
import {
  MLKEM_KEY_ALGORITHMS,
  mlKemAlgorithmToLevel,
} from '../../../tdf3/src/crypto/declarations.js';
import { Binary } from '../../../tdf3/src/binary.js';
import {
  DefaultCryptoService,
  generateMlKemKeyPair,
  importSymmetricKey,
} from '../../../tdf3/src/crypto/index.js';
import {
  decodeKemEnvelopeDer,
  encodeKemEnvelopeDer,
} from '../../../tdf3/src/crypto/core/mlkem-asn1.js';
import {
  isClientPublicKeyRejectionError,
  resolveSessionKeyAlgorithm,
} from '../../../tdf3/src/tdf.js';

// ML-KEM-768 ciphertext length, per FIPS 203.
const MLKEM768_CT_LEN = 1088;

describe('resolveSessionKeyAlgorithm', () => {
  const kao: KeyAccessObject = {
    type: 'mlkem-wrapped',
    url: 'https://example.com',
    protocol: 'kas',
  };

  for (const type of ['wrapped', 'ec-wrapped', 'mlkem-wrapped', 'remote'] as const) {
    for (const requested of PUBLIC_KEY_ALGORITHMS) {
      it(`preserves explicit ${requested} for ${type}, even with a malformed wrapped key`, () => {
        expect(
          resolveSessionKeyAlgorithm({ ...kao, type, wrappedKey: 'invalid!' }, requested)
        ).to.equal(requested);
      });
    }
  }

  for (const algorithm of MLKEM_KEY_ALGORITHMS) {
    it(`matches a KAO written by MlKemWrapped at ${algorithm}`, async () => {
      const keys = await generateMlKemKeyPair(mlKemAlgorithmToLevel(algorithm));
      const wrapped = new MlKemWrapped(
        kao.url,
        'test-kid',
        await DefaultCryptoService.exportPublicKeyPem(keys.publicKey),
        {},
        DefaultCryptoService,
        undefined,
        algorithm
      );
      const keyAccess = await wrapped.write(
        { uuid: 'test-policy' },
        await importSymmetricKey(new Uint8Array(32)),
        ''
      );
      expect(resolveSessionKeyAlgorithm(Object.freeze(keyAccess))).to.equal(algorithm);
    });
  }

  for (const [description, wrappedKey] of [
    ['missing', undefined],
    ['empty', ''],
    ['invalid base64', 'invalid!'],
    ['invalid DER', base64.encode('not a DER envelope')],
  ] as const) {
    it(`defaults to ML-KEM-1024 for a ${description} wrapped key`, () => {
      expect(resolveSessionKeyAlgorithm({ ...kao, wrappedKey })).to.equal('mlkem:1024');
    });
  }

  for (const length of [0, 768, 1087, 1089, 1567, 1569]) {
    it(`defaults to ML-KEM-1024 for an unknown ciphertext size (${length})`, () => {
      const wrappedKey = base64.encodeArrayBuffer(
        encodeKemEnvelopeDer(new Uint8Array(length), new Uint8Array(60))
      );
      expect(resolveSessionKeyAlgorithm({ ...kao, wrappedKey })).to.equal('mlkem:1024');
    });
  }

  for (const type of ['wrapped', 'ec-wrapped', 'remote'] as const) {
    it(`defaults to ML-KEM-1024 for ${type}`, () => {
      expect(resolveSessionKeyAlgorithm({ ...kao, type })).to.equal('mlkem:1024');
    });
  }
});

describe('isClientPublicKeyRejectionError', () => {
  for (const [url, reason] of [
    ['https://kas.example', '[invalid_argument] clientPublicKey parse failure'],
    ['https://kas.example', '[invalid_argument] clientPublicKey unsupported type'],
    ['https://kas.example', '{"error": "Invalid client public key"}'],
    ['https://[::1]:8443/kas', '[invalid_argument] clientPublicKey parse failure'],
  ] as const) {
    it(`matches createRewrapBadRequestError(${url}, ${reason})`, () => {
      expect(isClientPublicKeyRejectionError(createRewrapBadRequestError(url, reason))).to.be.true;
    });
  }

  it('matches errors thrown by handleRpcRewrapError and handleRpcRewrapErrorString', () => {
    let rpcErr: unknown;
    try {
      handleRpcRewrapError(
        new ConnectError('clientPublicKey parse failure', Code.InvalidArgument),
        'https://kas.example'
      );
    } catch (e) {
      rpcErr = e;
    }
    expect(isClientPublicKeyRejectionError(rpcErr)).to.be.true;

    let rpcStringErr: unknown;
    try {
      handleRpcRewrapErrorString(
        'InvalidArgument: clientPublicKey unsupported type',
        'https://kas.example'
      );
    } catch (e) {
      rpcStringErr = e;
    }
    expect(isClientPublicKeyRejectionError(rpcStringErr)).to.be.true;
  });

  describe('end-to-end REST 400 path via fetchWrappedKey', () => {
    const authProvider: AuthProvider = {
      updateClientPublicKey: () => Promise.resolve(),
      withCreds: (req: HttpRequest) => Promise.resolve(req),
    };

    afterEach(() => {
      sinon.restore();
    });

    it('matches REST 400 clientPublicKey rejection when Connect-RPC is unavailable', async () => {
      sinon.stub(console, 'warn');
      sinon.stub(globalThis, 'fetch').callsFake((input: RequestInfo | URL) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url.includes('/kas.AccessService/Rewrap')) {
          return Promise.resolve(new Response('404 Not Found', { status: 404 }));
        }
        return Promise.resolve(
          new Response('{"error": "Invalid client public key"}', { status: 400 })
        );
      });

      let caught: unknown;
      try {
        await fetchWrappedKey('https://kas.example/kas/v2/rewrap', 'token', authProvider, []);
      } catch (e) {
        caught = e;
      }
      expect(caught).to.be.instanceOf(InvalidFileError);
      expect(isClientPublicKeyRejectionError(caught)).to.be.true;
    });

    it('does not match non-clientPublicKey REST 400 responses', async () => {
      sinon.stub(console, 'warn');
      sinon.stub(globalThis, 'fetch').callsFake((input: RequestInfo | URL) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url.includes('/kas.AccessService/Rewrap')) {
          return Promise.resolve(new Response('404 Not Found', { status: 404 }));
        }
        return Promise.resolve(new Response('Invalid token format', { status: 400 }));
      });

      let caught: unknown;
      try {
        await fetchWrappedKey('https://kas.example/kas/v2/rewrap', 'token', authProvider, []);
      } catch (e) {
        caught = e;
      }
      expect(caught).to.be.instanceOf(InvalidFileError);
      expect(isClientPublicKeyRejectionError(caught)).to.be.false;
    });
  });

  for (const [label, error] of [
    [
      'generic bad request (tamper/policy)',
      createRewrapBadRequestError('https://kas.example', 'bad request'),
    ],
    [
      'KAS URL containing clientPublicKey with generic bad request',
      createRewrapBadRequestError(
        'https://clientpublickey.example/kas',
        '[invalid_argument] bad request'
      ),
    ],
    [
      'non-rewrap InvalidFileError without rewrapReason',
      new InvalidFileError(
        '400 for [https://kas.example]: rewrap bad request [[invalid_argument] clientPublicKey parse failure]'
      ),
    ],
    ['InvalidFileError with plain message', new InvalidFileError('clientPublicKey parse failure')],
    [
      'DecryptError subclass',
      new DecryptError(
        '400 for [https://kas.example]: rewrap bad request [[invalid_argument] clientPublicKey parse failure]'
      ),
    ],
    [
      'IntegrityError subclass',
      new IntegrityError(
        '400 for [https://kas.example]: rewrap bad request [[invalid_argument] clientPublicKey parse failure]'
      ),
    ],
    [
      'UnsafeUrlError subclass',
      new UnsafeUrlError(
        '400 for [https://kas.example]: rewrap bad request [[invalid_argument] clientPublicKey parse failure]',
        'https://kas.example'
      ),
    ],
    [
      'unsupported key type',
      createRewrapBadRequestError('https://kas.example', 'unsupported key type'),
    ],
    [
      'invalid ephemeral public key',
      createRewrapBadRequestError('https://kas.example', 'invalid ephemeral public key'),
    ],
    ['UnauthenticatedError', new UnauthenticatedError('401 clientPublicKey parse failure')],
    ['PermissionDeniedError', new PermissionDeniedError('403 clientPublicKey unsupported type')],
    ['ServiceError', new ServiceError('500 clientPublicKey parse failure')],
    ['NetworkError', new NetworkError('clientPublicKey parse failure')],
    ['plain Error', new Error('clientPublicKey parse failure')],
    ['non-error string', 'clientPublicKey parse failure'],
  ] as const) {
    it(`does not match ${label}`, () => {
      expect(isClientPublicKeyRejectionError(error)).to.be.false;
    });
  }
});

// Minimal CryptoService stub covering only what MlKemWrapped.write() touches:
// ML-KEM encapsulation, AES-GCM wrap of the DEK, and the policy-binding HMAC.
// (No HKDF/digest: ML-KEM uses the raw shared secret directly as the AES key.)
const mockCryptoService: CryptoService = {
  importPublicKey(): Promise<PublicKey> {
    return Promise.resolve({ _brand: 'PublicKey', algorithm: 'mlkem:768', mlKemLevel: 768 });
  },
  async mlKemEncapsulate() {
    return {
      ciphertext: new Uint8Array(MLKEM768_CT_LEN),
      sharedSecret: await importSymmetricKey(new Uint8Array(32)),
    };
  },
  randomBytes(length: number): Promise<Uint8Array> {
    return Promise.resolve(new Uint8Array(length));
  },
  encrypt() {
    return Promise.resolve({
      payload: Binary.fromArrayBuffer(new Uint8Array(16).buffer),
      authTag: Binary.fromArrayBuffer(new Uint8Array(16).buffer),
    });
  },
  hmac(): Promise<Uint8Array> {
    return Promise.resolve(new Uint8Array(32));
  },
} as unknown as CryptoService;

// Compile-time proof that ML-KEM support is an OPTIONAL CryptoService capability:
// `undefined` is assignable to the member type only when it is declared optional.
// If these become required again, assigning `true` to a `false` type fails the build.
const _mlKemEncapsulateIsOptional: undefined extends CryptoService['mlKemEncapsulate']
  ? true
  : false = true;
const _mlKemDecapsulateIsOptional: undefined extends CryptoService['mlKemDecapsulate']
  ? true
  : false = true;
const _generateMlKemKeyPairIsOptional: undefined extends CryptoService['generateMlKemKeyPair']
  ? true
  : false = true;
void _mlKemEncapsulateIsOptional;
void _mlKemDecapsulateIsOptional;
void _generateMlKemKeyPairIsOptional;

describe('MlKemWrapped', () => {
  const url = 'https://example.com';
  const kid = 'test-kid';
  const publicKey = 'test-public-key';
  const metadata = { key: 'value' };
  const sid = 'test-sid';
  const alg = 'mlkem:768' as const;
  const policy: Policy = { uuid: 'test-policy' };
  const encryptedMetadataStr = 'encrypted-metadata';

  it("initializes with type 'mlkem-wrapped' and level from alg", () => {
    const mlKemWrapped = new MlKemWrapped(
      url,
      kid,
      publicKey,
      metadata,
      mockCryptoService,
      sid,
      alg
    );
    expect(mlKemWrapped.type).to.equal('mlkem-wrapped');
    expect(mlKemWrapped.level).to.equal(768);
  });

  it("writes a KeyAccessObject with type 'mlkem-wrapped'", async () => {
    const mlKemWrapped = new MlKemWrapped(
      url,
      kid,
      publicKey,
      metadata,
      mockCryptoService,
      sid,
      alg
    );

    const dek = await importSymmetricKey(new Uint8Array([1, 2, 3, 4, 5]));
    const kao = await mlKemWrapped.write(policy, dek, encryptedMetadataStr);

    expect(kao).to.have.property('type', 'mlkem-wrapped');
    expect(kao).to.have.property('url', url);
    expect(kao).to.have.property('protocol', 'kas');
    expect(kao).to.have.property('wrappedKey');
    expect(kao).to.have.property('encryptedMetadata', base64.encode(encryptedMetadataStr));
    expect(kao).to.have.property('kid', kid);
    expect(kao).to.have.property('sid', sid);
    expect(kao.policyBinding).to.have.property('alg', 'HS256');

    // wrappedKey is a DER kemEnvelope { [0] kemCiphertext, [1] encryptedDek }
    // where encryptedDek = nonce(12) || aes-256-gcm ct || tag(16).
    const wrappedKey = kao.wrappedKey;
    expect(wrappedKey).to.be.a('string');
    if (!wrappedKey) return;
    const { kemCiphertext, encryptedDek } = decodeKemEnvelopeDer(
      new Uint8Array(base64.decodeArrayBuffer(wrappedKey))
    );
    expect(kemCiphertext.length).to.equal(MLKEM768_CT_LEN);
    expect(encryptedDek.length).to.equal(12 + 16 + 16);
  });

  it('requires a non-empty kid', () => {
    expect(
      () => new MlKemWrapped(url, '', publicKey, metadata, mockCryptoService, sid, alg)
    ).to.throw(ConfigurationError);
  });

  it('write() throws ConfigurationError when the CryptoService lacks ML-KEM support', async () => {
    // A custom (e.g. HSM-backed) service that predates post-quantum support: it
    // implements importPublicKey but omits the optional ML-KEM methods entirely.
    const noMlKemService: CryptoService = {
      importPublicKey(): Promise<PublicKey> {
        return Promise.resolve({ _brand: 'PublicKey', algorithm: 'mlkem:768', mlKemLevel: 768 });
      },
    } as unknown as CryptoService;

    const mlKemWrapped = new MlKemWrapped(url, kid, publicKey, metadata, noMlKemService, sid, alg);
    const dek = await importSymmetricKey(new Uint8Array([1, 2, 3, 4, 5]));

    let err: unknown;
    try {
      await mlKemWrapped.write(policy, dek, encryptedMetadataStr);
    } catch (e) {
      err = e;
    }
    expect(err).to.be.instanceOf(ConfigurationError);
  });
});
