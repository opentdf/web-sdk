import { expect } from 'chai';
import { base64, hex } from '../../../../src/encodings/index.js';
import { Binary } from '../../../../tdf3/src/binary.js';
import { Algorithms } from '../../../../tdf3/src/ciphers/index.js';
import { wrapMlKemPrivateKey, unwrapSymmetricKey } from '../../../../tdf3/src/crypto/core/keys.js';
import {
  decodeKemEnvelopeDer,
  encodeKemEnvelopeDer,
} from '../../../../tdf3/src/crypto/core/mlkem-asn1.js';
import { DefaultCryptoService } from '../../../../tdf3/src/crypto/index.js';
import { MlKemWrapped } from '../../../../tdf3/src/models/key-access.js';
import { ML_KEM_DECAP_KATS } from './mlkem-cross-fork-vectors.js';

// The same ACVP cases, DEK, nonce and manually assembled envelope are used by
// the legacy fork. The sealed bytes below were independently generated with
// AES-256-GCM using the NIST shared secret directly (no HKDF or AAD).
const sealedHex = {
  768: 'afbbf197ccafde99a74024c254da3a7382f71e0ad6fec4560c545207f85201eb35077c83dee66277647836328b256435',
  1024: '3ffce3c3356cf54bcb19776f225ac025c763a9d7dd77eaa18d7869a62a914b62c67d5526874f437a9f4cd2b0ea765e96',
} as const;
const headerHex = {
  768: '3082048280820440',
  1024: '3082066280820620',
} as const;
const bytes = (value: string) => new Uint8Array(hex.decodeArrayBuffer(value));
const nonce = bytes('000102030405060708090a0b');
const dek = new Uint8Array(32).fill(0x5a);

function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

describe('cross-fork ML-KEM direct-wrap vectors', () => {
  for (const kat of ML_KEM_DECAP_KATS) {
    it(`reads and writes the ML-KEM-${kat.level} ACVP tcId ${kat.tcId} envelope`, async () => {
      const ciphertext = bytes(kat.c);
      const encryptedDek = concat(nonce, bytes(sealedHex[kat.level]));
      // Assemble DER independently of the SDK encoder: SEQUENCE, [0], [1].
      const expected = concat(bytes(headerHex[kat.level]), ciphertext, bytes('813c'), encryptedDek);
      const decoded = decodeKemEnvelopeDer(expected);
      expect(decoded.kemCiphertext).to.deep.equal(new Uint8Array(ciphertext));
      expect(decoded.encryptedDek).to.deep.equal(new Uint8Array(encryptedDek));
      expect(encodeKemEnvelopeDer(decoded.kemCiphertext, decoded.encryptedDek)).to.deep.equal(
        new Uint8Array(expected)
      );

      const privateKey = wrapMlKemPrivateKey(
        new Uint8Array(hex.decodeArrayBuffer(kat.dk)),
        kat.level
      );
      const sharedSecret = await DefaultCryptoService.mlKemDecapsulate!(
        privateKey,
        decoded.kemCiphertext
      );
      expect(unwrapSymmetricKey(sharedSecret)).to.deep.equal(
        new Uint8Array(hex.decodeArrayBuffer(kat.k))
      );
      const result = await DefaultCryptoService.decrypt(
        Binary.fromArrayBuffer(new Uint8Array(encryptedDek.subarray(12)).buffer),
        sharedSecret,
        Binary.fromArrayBuffer(new Uint8Array(nonce).buffer),
        Algorithms.AES_256_GCM
      );
      expect(new Uint8Array(result.payload.asArrayBuffer())).to.deep.equal(new Uint8Array(dek));

      // Fix encapsulation and nonce so the real KAO writer must produce exactly
      // the fork's envelope, policy binding and required wire fields.
      const pair = await DefaultCryptoService.generateMlKemKeyPair!(kat.level);
      const service = {
        ...DefaultCryptoService,
        mlKemEncapsulate: () =>
          Promise.resolve({ ciphertext: new Uint8Array(ciphertext), sharedSecret }),
        randomBytes: (length: number) => {
          expect(length).to.equal(12);
          return Promise.resolve(new Uint8Array(nonce));
        },
      };
      const kao = await new MlKemWrapped(
        'https://kas.example',
        'test-kid',
        await service.exportPublicKeyPem(pair.publicKey),
        {},
        service,
        undefined,
        `mlkem:${kat.level}`
      ).write({ uuid: 'test-policy' }, await service.importSymmetricKey(dek), '');
      expect(kao).to.include({
        type: 'mlkem-wrapped',
        url: 'https://kas.example',
        protocol: 'kas',
        kid: 'test-kid',
        schemaVersion: '1.0',
        wrappedKey: base64.encodeArrayBuffer(expected),
      });
      expect(kao.policyBinding).to.deep.equal({
        alg: 'HS256',
        hash: 'Y2M3MDI0OTYzZGI3YjRjMTBiMjdhY2I3YTYwMDYwOGY1N2EyNzNmODA4ZGIzYmMzM2ZkMzI2YmEwY2RlZDA1Zg==',
      });
    });
  }
});
