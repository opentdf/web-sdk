import {
  type CryptoService,
  type KeyPair,
  type PrivateKey,
} from '../../tdf3/src/crypto/declarations.js';
import { signJwt, type JwtHeader, type JwtPayload } from '../../tdf3/src/crypto/jwt.js';
import type { DPoPModeResolver } from './dpop-mode.js';
import type { DPoPNonceCache } from './dpop-nonce.js';

export type HttpMethod =
  'GET' | 'HEAD' | 'POST' | 'PUT' | 'DELETE' | 'CONNECT' | 'OPTIONS' | 'TRACE' | 'PATCH';

/**
 * Generic HTTP request interface used by AuthProvider implementers.
 */
export class HttpRequest {
  headers: Record<string, string>;

  method: HttpMethod;

  params?: object;

  url: string;

  /** DPoP `htu` override for RPCs; `url` remains the actual request URL. */
  dpopHtu?: string;

  body?: BodyInit | null;

  constructor() {
    this.headers = {};
    this.params = {};
    this.method = 'POST';
    this.url = '';
  }
}

/**
 * Appends the given `newHeaders` to the headers listed in HttpRequest, overwriting
 * any with the same name. NOTE: Case sensitive.
 * @param httpReq the source request
 * @param newHeaders header name/value pairs
 * @returns an updated variant of the request
 */
export function withHeaders(httpReq: HttpRequest, newHeaders: Record<string, string>): HttpRequest {
  const headers = {
    ...httpReq.headers,
    ...newHeaders,
  };
  return { ...httpReq, headers };
}

function getTimestampInSeconds() {
  return Math.floor(Date.now() / 1000);
}

/**
 * Generate a JWT (or JWS-ed object)
 * @param toSign the data to sign. Interpreted as JwtPayload but AFAIK this isn't required
 * @param privateKey an opaque RSA private key
 * @param cryptoService the crypto service to use for signing
 * @param jwtProtectedHeader optional JWT header, defaults to RS256
 * @returns the signed object, with a JWS header. This may be a JWT.
 */
export async function reqSignature(
  toSign: unknown,
  privateKey: PrivateKey,
  cryptoService: CryptoService,
  jwtProtectedHeader: JwtHeader = { alg: 'RS256' }
) {
  const now = getTimestampInSeconds();
  const anHour = 3600;
  const payload: JwtPayload = {
    ...(toSign as JwtPayload),
    iat: now - anHour,
    exp: now + anHour,
  };
  return signJwt(cryptoService, payload, privateKey, jwtProtectedHeader);
}

/**
 * A utility type for getting and updating a bearer token to associate with
 * HTTP requests to the backend services, notably rewrap and upsert endpoints.
 *
 * In the TDF protocol, this bearer token will be a wrapper around a signed
 * ephemeral key, to be included in
 * [the claims object](https://github.com/opentdf/spec/blob/main/schema/ClaimsObject.md).
 */
export type AuthProvider = {
  /**
   * Enables per-origin DPoP proof-style discovery for Connect RPC requests. When
   * set, `authProviderInterceptor` passes `withCreds` the absolute request URL
   * and the negotiated proof `htu` in `dpopHtu`, instead of the bare path.
   */
  readonly dpopModeResolver?: DPoPModeResolver;
  /**
   * This function should be called if the consumer of this auth provider
   * changes the client keypair, or wishes to set the keypair after creating
   * the object.
   *
   * Calling this function will (optionally) trigger a forcible token refresh
   * using the cached refresh token, and update the auth server config with the
   * current key.
   *
   * @param signingKey the client signing key pair (opaque keys). Will be bound
   * to the OIDC token and require a DPoP header, when set.
   */
  updateClientPublicKey(signingKey?: KeyPair): Promise<void>;

  /**
   * Augment the provided http request with custom auth info to be used by backend services.
   *
   * @param httpReq - Required. An http request pre-populated with the data public key.
   */
  withCreds(httpReq: HttpRequest): Promise<HttpRequest>;

  /**
   * DPoP-Nonce cache (RFC 9449 §8), keyed by origin. Optional: consumers fall
   * back to the shared `defaultNonceCache` when it is absent, so custom/legacy
   * providers keep working. SDK providers expose the cache their own proofs read
   * and write (the shared default unless a dedicated cache was injected for
   * per-client isolation), so the auth interceptor and the transport read the
   * same instance. Decorators that wrap a provider should forward this.
   */
  nonceCache?: DPoPNonceCache;
};

export function isAuthProvider(a?: unknown): a is AuthProvider {
  if (!a || typeof a != 'object') {
    return false;
  }
  return 'withCreds' in a;
}
