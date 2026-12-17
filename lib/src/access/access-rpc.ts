import type { CallOptions } from '@connectrpc/connect';
import type { KasPublicKeyAlgorithm, KasPublicKeyInfo } from '../access.js';
import { isPublicKeyAlgorithm, OriginAllowList } from '../access.js';

import { type AuthConfig, resolveInterceptors } from '../auth/interceptors.js';
import { isAuthProvider } from '../auth/auth.js';
import {
  ConfigurationError,
  createRewrapBadRequestError,
  NetworkError,
  PermissionDeniedError,
  ServiceError,
  UnauthenticatedError,
} from '../errors.js';
import { PlatformClient } from '../platform.js';
import type { RewrapResponse } from '../platform/kas/kas_pb.js';
import type { ListKeyAccessServersResponse } from '../platform/policy/kasregistry/key_access_server_registry_pb.js';
import {
  extractRpcErrorMessage,
  getPlatformUrlFromKasEndpoint,
  validateSecureUrl,
} from '../utils.js';
import { X_REWRAP_ADDITIONAL_CONTEXT } from './constants.js';
import { ConnectError, Code } from '@connectrpc/connect';

/**
 * Get a rewrapped access key to the document, if possible
 * @param url Key access server rewrap endpoint
 * @param signedRequestToken a signed request with an encrypted document key
 * @param auth Authorization middleware
 * @param rewrapAdditionalContextHeader optional value for 'X-Rewrap-Additional-Context'
 */
export async function fetchWrappedKey(
  url: string,
  signedRequestToken: string,
  auth: AuthConfig,
  rewrapAdditionalContextHeader?: string
): Promise<RewrapResponse> {
  const platformUrl = getPlatformUrlFromKasEndpoint(url);
  // Share the provider's per-client nonce cache so the transport's nonce capture
  // and the auth interceptor's retry read the same instance (RFC 9449 §9).
  const nonceCache = isAuthProvider(auth) ? auth.nonceCache : undefined;
  const platform = new PlatformClient({
    interceptors: resolveInterceptors(auth),
    platformUrl,
    nonceCache,
  });
  const options: CallOptions = {};
  if (rewrapAdditionalContextHeader) {
    options.headers = {
      [X_REWRAP_ADDITIONAL_CONTEXT]: rewrapAdditionalContextHeader,
    };
  }
  let response: RewrapResponse;
  try {
    response = await platform.v1.access.rewrap({ signedRequestToken }, options);
  } catch (e) {
    handleRpcRewrapError(e, platformUrl);
  }
  return response;
}

export function handleRpcRewrapError(e: unknown, platformUrl: string): never {
  if (e instanceof ConnectError) {
    switch (e.code) {
      case Code.InvalidArgument: // 400 Bad Request
        throw createRewrapBadRequestError(platformUrl, e.message);
      case Code.PermissionDenied: // 403 Forbidden
        throw new PermissionDeniedError(
          `403 for [${platformUrl}]; rewrap permission denied: forbidden`
        );
      case Code.Unauthenticated: // 401 Unauthorized
        throw new UnauthenticatedError(`401 for [${platformUrl}]; rewrap auth failure`);
      case Code.Internal:
      case Code.Unimplemented:
      case Code.DataLoss:
      case Code.Unknown:
      case Code.DeadlineExceeded:
      case Code.Unavailable: // >=500 Server Error
        throw new ServiceError(
          `${e.code} for [${platformUrl}]: rewrap failure due to service error [${e.message}]`
        );
      default:
        throw new NetworkError(`[${platformUrl}] [Rewrap] ${e.message}`);
    }
  }
  throw new NetworkError(`[${platformUrl}] [Rewrap] ${extractRpcErrorMessage(e)}`);
}

export function handleRpcRewrapErrorString(
  e: string,
  platformUrl: string,
  requiredObligations?: string[]
): never {
  if (e.includes(Code[Code.InvalidArgument])) {
    // 400 Bad Request
    throw createRewrapBadRequestError(platformUrl, e);
  }
  if (e.includes(Code[Code.PermissionDenied])) {
    if (requiredObligations && requiredObligations.length > 0) {
      throw new PermissionDeniedError(
        `403 for [${platformUrl}]; rewrap permission denied: forbidden`,
        requiredObligations
      );
    }
    throw new PermissionDeniedError(
      `403 for [${platformUrl}]; rewrap permission denied: forbidden`
    );
  }
  if (e.includes(Code[Code.Unauthenticated])) {
    // 401 Unauthorized
    throw new UnauthenticatedError(`401 for [${platformUrl}]; rewrap auth failure`);
  }
  if (
    e.includes(Code[Code.Internal]) ||
    e.includes(Code[Code.Unimplemented]) ||
    e.includes(Code[Code.DataLoss]) ||
    e.includes(Code[Code.Unknown]) ||
    e.includes(Code[Code.DeadlineExceeded]) ||
    e.includes(Code[Code.Unavailable])
  ) {
    // >=500
    throw new ServiceError(`500+ [${platformUrl}]: rewrap failure due to service error [${e}]`);
  }
  throw new NetworkError(`[${platformUrl}] [Rewrap] ${e}`);
}

export async function fetchKeyAccessServers(
  platformUrl: string,
  auth: AuthConfig
): Promise<OriginAllowList> {
  let nextOffset = 0;
  const allServers = [];
  // Share the provider's per-client nonce cache (see fetchWrappedKey above).
  const nonceCache = isAuthProvider(auth) ? auth.nonceCache : undefined;
  const platform = new PlatformClient({
    interceptors: resolveInterceptors(auth),
    platformUrl,
    nonceCache,
  });

  do {
    let response: ListKeyAccessServersResponse;
    try {
      response = await platform.v1.keyAccessServerRegistry.listKeyAccessServers({
        pagination: {
          offset: nextOffset,
        },
      });
    } catch (e) {
      throw new NetworkError(
        `[${platformUrl}] [ListKeyAccessServers] ${extractRpcErrorMessage(e)}`
      );
    }

    allServers.push(...response.keyAccessServers);
    nextOffset = response?.pagination?.nextOffset || 0;
  } while (nextOffset > 0);

  const serverUrls = allServers.map((server) => server.uri);
  // add base platform kas
  if (!serverUrls.includes(`${platformUrl}/kas`)) {
    serverUrls.push(`${platformUrl}/kas`);
  }

  return new OriginAllowList(serverUrls, false);
}

interface PlatformBaseKey {
  kas_id?: string;
  kas_uri: string;
  public_key: {
    algorithm: KasPublicKeyAlgorithm;
    kid: string;
    pem: string;
  };
}

function isBaseKey(baseKey?: unknown): baseKey is PlatformBaseKey {
  if (!baseKey) {
    return false;
  }
  const bk = baseKey as PlatformBaseKey;
  return (
    !!bk.kas_uri &&
    !!bk.public_key &&
    typeof bk.public_key === 'object' &&
    !!bk.public_key.pem &&
    !!bk.public_key.algorithm &&
    isPublicKeyAlgorithm(bk.public_key.algorithm)
  );
}

/**
 * Fetch a KAS public key using the KAS `PublicKey` RPC.
 * @deprecated Use the policy `GetKeyMappingsByFqns` RPC for attribute-mapped KAS keys,
 * or the platform's `.well-known` `base_key` for the base public key.
 */
export async function fetchKasPubKey(
  kasEndpoint: string,
  algorithm?: KasPublicKeyAlgorithm
): Promise<KasPublicKeyInfo> {
  if (!kasEndpoint) {
    throw new ConfigurationError('KAS definition not found');
  }
  // Logs insecure KAS. Secure is enforced in constructor
  validateSecureUrl(kasEndpoint);

  const platformUrl = getPlatformUrlFromKasEndpoint(kasEndpoint);
  const platform = new PlatformClient({
    platformUrl,
  });
  try {
    const { kid, publicKey } = await platform.v1.access.publicKey({
      algorithm: algorithm || 'rsa:2048',
      v: '2',
    });
    const result: KasPublicKeyInfo = {
      publicKey,
      url: kasEndpoint,
      algorithm: algorithm || 'rsa:2048',
      ...(kid && { kid }),
    };
    return result;
  } catch (e) {
    throw new NetworkError(`[${platformUrl}] [PublicKey] ${extractRpcErrorMessage(e)}`);
  }
}

/**
 * Fetch the base public key from WellKnownConfiguration of the platform.
 * @param kasEndpoint The KAS endpoint URL.
 * @throws {ConfigurationError} If the KAS endpoint is not defined, or the platform config is missing its BaseKey.
 * @throws {NetworkError} If there is an error fetching the WellKnownConfiguration from the platform.
 * @returns The base public key information for the KAS endpoint.
 */
export async function fetchKasBasePubKey(kasEndpoint: string): Promise<KasPublicKeyInfo> {
  if (!kasEndpoint) {
    throw new ConfigurationError('KAS definition not found');
  }
  validateSecureUrl(kasEndpoint);

  const platformUrl = getPlatformUrlFromKasEndpoint(kasEndpoint);
  const platform = new PlatformClient({
    platformUrl,
  });
  try {
    const { configuration } = await platform.v1.wellknown.getWellKnownConfiguration({});
    const baseKey = configuration?.base_key as unknown as PlatformBaseKey;
    if (!isBaseKey(baseKey)) {
      throw new ConfigurationError(
        `Invalid Platform Configuration: [${kasEndpoint}] is missing BaseKey in WellKnownConfiguration`
      );
    }

    const result: KasPublicKeyInfo = {
      publicKey: baseKey.public_key.pem,
      url: baseKey.kas_uri,
      algorithm: baseKey.public_key.algorithm,
      kid: baseKey.public_key.kid,
    };
    return result;
  } catch (e) {
    // A malformed platform config is not a network fault — re-throw it unchanged
    // rather than masking it behind a [PublicKey] network-error banner. Only wrap
    // genuine RPC/transport failures.
    if (e instanceof ConfigurationError) {
      throw e;
    }
    throw new NetworkError(`[${platformUrl}] [PublicKey] ${extractRpcErrorMessage(e)}`);
  }
}
