import type { KasPublicKeyAlgorithm, KasPublicKeyInfo } from '../access.js';
import { OriginAllowList } from '../access.js';
import type { AuthProvider, HttpRequest } from '../auth/auth.js';
import { defaultNonceCache, sendWithNonceRetry, toOrigin } from '../auth/dpop-nonce.js';
import {
  ConfigurationError,
  createRewrapBadRequestError,
  NetworkError,
  PermissionDeniedError,
  ServiceError,
  UnauthenticatedError,
  asError,
} from '../errors.js';
import { validateSecureUrl } from '../utils.js';

/** fetch() options shared by the authenticated legacy requests. */
type FetchInit = Omit<RequestInit, 'method' | 'headers' | 'body'>;

/**
 * Signs `httpReq` via the AuthProvider, sends it, and handles a single
 * DPoP-Nonce challenge (RFC 9449 §9): if a resource server rejects the request
 * with a fresh `DPoP-Nonce` header, cache the nonce and retry once so
 * `withCreds` can mint a proof carrying it. Non-DPoP providers and servers
 * never emit a `DPoP-Nonce`, so they take the single-request path unchanged.
 *
 * The caller keeps ownership of status-code handling; this only owns transport
 * and the nonce retry.
 */
async function fetchWithCredsAndNonceRetry(
  authProvider: AuthProvider,
  httpReq: HttpRequest,
  init: FetchInit,
  networkErrorMessage: string
): Promise<Response> {
  const send = async (): Promise<Response> => {
    const req = await authProvider.withCreds(httpReq);
    try {
      return await fetch(req.url, {
        ...init,
        method: req.method,
        headers: req.headers,
        body: req.body as BodyInit,
      });
    } catch (e) {
      throw new NetworkError(`${networkErrorMessage} [${req.url}]`, asError(e));
    }
  };

  // Non-absolute URLs have no origin; nonce caching is origin-keyed, so those pass through.
  const origin = toOrigin(httpReq.url);
  if (!origin) {
    return send();
  }

  // Use the provider's per-client cache so the retry proof carries the nonce
  // withCreds reads back (falls back to the shared default for custom providers).
  // `send` re-signs through withCreds, which reads the refreshed nonce from that
  // cache itself, so the nonce argument is unused here.
  const nonceCache = authProvider.nonceCache ?? defaultNonceCache;
  return sendWithNonceRetry(nonceCache, origin, 'legacy fetch', () => send());
}

export type RewrapRequest = {
  signedRequestToken: string;
};

export type RewrapResponseLegacy = {
  metadata: Record<string, unknown>;
  entityWrappedKey: string;
  sessionPublicKey: string;
  schemaVersion: string;
};

type KeyAccessServerPage = {
  keyAccessServers?: Array<{ uri?: string }>;
  pagination?: { nextOffset?: number };
};

/**
 * Get a rewrapped access key to the document, if possible
 * @param url Key access server rewrap endpoint
 * @param requestBody a signed request with an encrypted document key
 * @param authProvider Authorization middleware
 * @param rewrapAdditionalContextHeader optional value for 'X-Rewrap-Additional-Context'
 */
export async function fetchWrappedKey(
  url: string,
  requestBody: RewrapRequest,
  authProvider: AuthProvider
): Promise<RewrapResponseLegacy> {
  const response = await fetchWithCredsAndNonceRetry(
    authProvider,
    {
      url,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(requestBody),
    },
    {
      mode: 'cors', // no-cors, *cors, same-origin
      cache: 'no-cache', // *default, no-cache, reload, force-cache, only-if-cached
      credentials: 'same-origin', // include, *same-origin, omit
      redirect: 'follow', // manual, *follow, error
      referrerPolicy: 'no-referrer', // no-referrer, *no-referrer-when-downgrade, origin, origin-when-cross-origin, same-origin, strict-origin, strict-origin-when-cross-origin, unsafe-url
    },
    'unable to fetch wrapped key from'
  );

  if (!response.ok) {
    switch (response.status) {
      case 400:
        throw createRewrapBadRequestError(url, await response.text());
      case 401:
        throw new UnauthenticatedError(`401 for [${url}]; rewrap auth failure`);
      case 403:
        throw new PermissionDeniedError(`403 for [${url}]; rewrap permission denied: forbidden`);
      default:
        if (response.status >= 500) {
          throw new ServiceError(
            `${response.status} for [${url}]: rewrap failure due to service error [${await response.text()}]`
          );
        }
        throw new NetworkError(`POST ${url} => ${response.status} ${response.statusText}`);
    }
  }

  return (await response.json()) as RewrapResponseLegacy;
}

export async function fetchKeyAccessServers(
  platformUrl: string,
  authProvider: AuthProvider
): Promise<OriginAllowList> {
  let nextOffset = 0;
  const allServers: string[] = [];
  do {
    const requestUrl = `${platformUrl}/key-access-servers?pagination.offset=${nextOffset}`;
    const response = await fetchWithCredsAndNonceRetry(
      authProvider,
      {
        url: requestUrl,
        method: 'GET',
        headers: {
          'Content-Type': 'application/json',
        },
      },
      {
        mode: 'cors',
        cache: 'no-cache',
        credentials: 'same-origin',
        redirect: 'follow',
        referrerPolicy: 'no-referrer',
      },
      'unable to fetch kas list from'
    );
    // if we get an error from the kas registry, throw an error
    if (!response.ok) {
      throw new ServiceError(
        `unable to fetch kas list from [${requestUrl}], status: ${response.status}`
      );
    }
    const page = (await response.json()) as KeyAccessServerPage;
    const keyAccessServers = page.keyAccessServers ?? [];
    allServers.push(...keyAccessServers.flatMap((server) => (server.uri ? [server.uri] : [])));
    nextOffset = page.pagination?.nextOffset ?? 0;
  } while (nextOffset > 0);

  const serverUrls = allServers;
  // add base platform kas
  if (!serverUrls.includes(`${platformUrl}/kas`)) {
    serverUrls.push(`${platformUrl}/kas`);
  }

  return new OriginAllowList(serverUrls, false);
}

/**
 * Fetch a KAS public key using the `/v2/kas_public_key` REST endpoint.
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

  // Parse kasEndpoint to URL, then append to its path and update its query parameters
  let pkUrlV2: URL;
  try {
    pkUrlV2 = new URL(kasEndpoint);
  } catch (e) {
    throw new ConfigurationError(`KAS definition invalid: [${kasEndpoint}]`, asError(e));
  }
  if (!pkUrlV2.pathname.endsWith('kas_public_key')) {
    if (!pkUrlV2.pathname.endsWith('/')) {
      pkUrlV2.pathname += '/';
    }
    pkUrlV2.pathname += 'v2/kas_public_key';
  }
  pkUrlV2.searchParams.set('algorithm', algorithm || 'rsa:2048');
  if (!pkUrlV2.searchParams.get('v')) {
    pkUrlV2.searchParams.set('v', '2');
  }

  let kasPubKeyResponseV2: Response;
  try {
    kasPubKeyResponseV2 = await fetch(pkUrlV2);
  } catch (e) {
    throw new NetworkError(`unable to fetch public key from [${pkUrlV2}]`, asError(e));
  }
  if (!kasPubKeyResponseV2.ok) {
    switch (kasPubKeyResponseV2.status) {
      case 404:
        throw new ConfigurationError(`404 for [${pkUrlV2}]`);
      case 401:
        throw new UnauthenticatedError(`401 for [${pkUrlV2}]`);
      case 403:
        throw new PermissionDeniedError(`403 for [${pkUrlV2}]`);
      default:
        throw new NetworkError(
          `${pkUrlV2} => ${kasPubKeyResponseV2.status} ${kasPubKeyResponseV2.statusText}`
        );
    }
  }
  const jsonContent = (await kasPubKeyResponseV2.json()) as Partial<KasPublicKeyInfo>;
  const { publicKey, kid } = jsonContent;
  if (!publicKey) {
    throw new NetworkError(
      `invalid response from public key endpoint [${JSON.stringify(jsonContent)}]`
    );
  }
  return {
    publicKey,
    url: kasEndpoint,
    algorithm: algorithm || 'rsa:2048',
    ...(kid && { kid }),
  };
}
