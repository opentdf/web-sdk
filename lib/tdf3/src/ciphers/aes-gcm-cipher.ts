import { Binary } from '../binary.js';
import { Algorithms } from './algorithms.js';
import { SymmetricCipher } from './symmetric-cipher-base.js';
import * as NativeCryptoService from '../crypto/index.js';
import { decryptBufferSource } from '../crypto/core/symmetric.js';
import { concatUint8, toArrayBuffer, toCryptoBytes } from '../utils/index.js';
import { ConfigurationError } from '../../../src/errors.js';

import {
  type CryptoService,
  type DecryptResult,
  type EncryptResult,
  type SymmetricKey,
} from '../crypto/declarations.js';

const KEY_LENGTH = 32;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;

type ProcessGcmPayload = {
  payload: Binary;
  payloadIv: Binary;
};
// Should this be a Binary, Buffer, or... both?
function processGcmPayload(source: ArrayBuffer): ProcessGcmPayload {
  // Read the 12 byte IV from the beginning of the stream
  const payloadIv = Binary.fromArrayBuffer(source.slice(0, 12));

  return {
    // WebCrypto AES-GCM expects ciphertext with the auth tag appended, so keep
    // the tag attached instead of splitting and re-concatenating it later.
    payload: Binary.fromArrayBuffer(source.slice(12)),
    payloadIv,
  };
}

export class AesGcmCipher extends SymmetricCipher {
  constructor(cryptoService: CryptoService) {
    super(cryptoService);
    this.name = 'AES-256-GCM';
    this.ivLength = IV_LENGTH;
    this.keyLength = KEY_LENGTH;
  }

  override encryptedPayloadSize(plaintextSize: number): number {
    return IV_LENGTH + plaintextSize + AUTH_TAG_LENGTH;
  }

  /**
   * Encrypts the payload using AES w/ GCM mode.  This function will take the
   * result from the crypto service and construct the payload automatically from
   * it's parts.  There is no need to process the payload.
   */
  override async encrypt(payload: Binary, key: SymmetricKey, iv: Binary): Promise<EncryptResult> {
    // The reader (`processGcmPayload`) assumes a 12-byte IV prefix. Any other
    // length would write a TDF that cannot be parsed back, so refuse here
    // rather than emit the damage.
    if (iv.length() !== IV_LENGTH) {
      throw new ConfigurationError(
        `Invalid AES-GCM IV length: ${iv.length()}; must be exactly ${IV_LENGTH} bytes`
      );
    }
    const toConcat: Uint8Array[] = [];
    const result = await this.cryptoService.encrypt(payload, key, iv, Algorithms.AES_256_GCM);
    toConcat.push(new Uint8Array(iv.asArrayBuffer()));
    toConcat.push(new Uint8Array(result.payload.asArrayBuffer()));
    if (result.authTag) {
      toConcat.push(new Uint8Array(result.authTag.asArrayBuffer()));
    }
    result.payload = Binary.fromArrayBuffer(concatUint8(toConcat).buffer);
    return result;
  }

  /**
   * Decrypts one `encrypt` output. The IV comes from the buffer's own 12-byte
   * prefix, so the base class's optional `iv` argument is not accepted here.
   */
  override async decrypt(
    buffer: ArrayBuffer | Uint8Array,
    key: SymmetricKey
  ): Promise<DecryptResult> {
    const input = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);

    // Only the unmodified native provider can bypass its decrypt callback.
    // Wrappers may retain the native name while supplying their own crypto.
    if (
      (this.cryptoService === NativeCryptoService ||
        this.cryptoService === NativeCryptoService.DefaultCryptoService) &&
      this.cryptoService.decrypt === NativeCryptoService.decrypt
    ) {
      return decryptBufferSource(
        toCryptoBytes(input.subarray(12)),
        key,
        toCryptoBytes(input.subarray(0, 12)),
        Algorithms.AES_256_GCM
      );
    }

    const { payload, payloadIv } = processGcmPayload(toArrayBuffer(input));

    return this.cryptoService.decrypt(payload, key, payloadIv, Algorithms.AES_256_GCM);
  }
}
