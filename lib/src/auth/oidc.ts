import { default as dpopFn } from './dpop.js';
import type { HttpRequest } from './auth.js';
import { withHeaders } from './auth.js';
import { isTokenExpired, resolveTokenExpiry } from './tokenExpiry.js';
import { base64 } from '../encodings/index.js';
import { ConfigurationError, TdfError } from '../errors.js';
import { rstrip } from '../utils.js';
import { type CryptoService, type KeyPair } from '../../tdf3/src/crypto/declarations.js';
import { DPoPModeResolver, fullDPoPHTU, type DPoPMode } from './dpop-mode.js';
import type { DPoPNonceCache } from './dpop-nonce.js';
import { defaultNonceCache, sendWithNonceRetry, toOrigin } from './dpop-nonce.js';

/**
 * Common fields used by all OIDC credentialing flows.
 */
export type CommonCredentials = {
  /** The OIDC client ID used for token issuance and exchange flows */
  clientId: string;
  /** The endpoint of the OIDC IdP to authenticate against, ex. 'https://keycloak.opentdf.local/auth' */
  oidcOrigin: string;
  oidcTokenEndpoint?: string;
  oidcUserInfoEndpoint?: string;
  /** Whether or not DPoP is enabled. */
  dpopEnabled?: boolean;
  /** Resource-server proof style; defaults to per-origin discovery when DPoP is enabled. */
  dpopMode?: DPoPMode;

  /**
   * The client's DPoP/signing key pair, bound to the issued OIDC token (as
   * `cnf.jkt`) when DPoP is enabled. May be supplied here or bound later via
   * `updateClientPublicKey`, which forces a token refresh so the new key takes
   * effect.
   */
  signingKey?: KeyPair;
};

/**
 * Information needed for Client Secret OIDC credentialing flow
 */
export type ClientSecretCredentials = CommonCredentials & {
  exchange: 'client';
  /** The OIDC client secret, used for token issuance and exchange flows */
  clientSecret: string;
};

/**
 * Information needed for getting new access tokens with a refresh token
 */
export type RefreshTokenCredentials = CommonCredentials & {
  exchange: 'refresh';
  /** The OIDC refresh token content */
  refreshToken: string;
};

/**
 * Information needed to exchange a standard or external JWT for a TDF claims
 * annotated JWT
 */
export type ExternalJwtCredentials = CommonCredentials & {
  exchange: 'external';
  /** The external JWT used for exchange */
  externalJwt: string;
};

export type OIDCCredentials =
  ClientSecretCredentials | ExternalJwtCredentials | RefreshTokenCredentials;

const qstringify = (obj: Record<string, string>) => new URLSearchParams(obj).toString();

export type AccessTokenResponse = {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
};

/**
 * Class that provides OIDC functionality to auth providers, assuming 'enhanced'
 * tokens and sessions with tdf_claims and either one or both of signing keys
 * or DPoP.
 *
 * Note that this class itself is not a provider - providers implement
 * `AuthProvider` and make use of this class.
 *
 * Both browser and non-browser flows use OIDC, but the supported OIDC auth
 * mechanisms differ between  public (e.g. browser) clients, and confidential
 * (e.g. Node) clients.
 *
 * The non-browser flow just expects a `clientId` and `clientSecret` to be
 * provided in the `clientConfig`, and will use that
 * to grant tokens via the OIDC `clientCredentials` flow.
 *
 * For either kind of client, the client's public key must be set in all OIDC
 * token requests in order to recieve a token with valid TDF claims. The public
 * key may be passed to this provider's constructor, or supplied
 * post-construction by calling @see updateClientPublicKey, which forces an
 * explicit token refresh
 */
export class AccessToken {
  config: OIDCCredentials;

  request?: (input: RequestInfo, init?: RequestInit) => Promise<Response>;

  data?: AccessTokenResponse;

  baseUrl: string;
  tokenEndpoint: string;
  userInfoEndpoint: string;

  signingKey?: KeyPair;

  extraHeaders: Record<string, string> = {};

  /** Absolute expiry (seconds since epoch) of the cached access token in `data`. */
  cachedExpiry?: number;

  /** In-flight token exchange, used to dedupe concurrent `get()` calls. */
  inFlight?: Promise<string>;

  cryptoService: CryptoService;

  readonly dpopModeResolver?: DPoPModeResolver;

  /**
   * DPoP-Nonce cache (RFC 9449 §8). Defaults to the shared {@link defaultNonceCache}
   * so the interceptor, transport, and `withCreds` stay consistent even when a
   * provider is wrapped by a decorator that doesn't forward `nonceCache`. Pass a
   * dedicated {@link DPoPNonceCache} to the constructor for per-client isolation;
   * it is exposed on providers via `nonceCache` so the auth layer reads the same instance.
   */
  readonly nonceCache: DPoPNonceCache;

  constructor(
    cfg: OIDCCredentials,
    cryptoService: CryptoService,
    request?: typeof fetch,
    nonceCache: DPoPNonceCache = defaultNonceCache
  ) {
    this.dpopModeResolver = cfg.dpopEnabled
      ? new DPoPModeResolver({
          mode: cfg.dpopMode,
          // Read `request` at call time so discovery follows the same transport as token calls.
          fetch: (input, init) =>
            (this.request ?? fetch)(input instanceof URL ? input.href : input, init),
        })
      : undefined;
    if (!cfg.clientId) {
      throw new ConfigurationError(
        'A Keycloak client identifier is currently required for all auth mechanisms'
      );
    }
    if (cfg.exchange === 'client' && !cfg.clientSecret) {
      throw new ConfigurationError(
        'When using client credentials, both clientId and clientSecret are required'
      );
    }
    if (cfg.exchange === 'refresh' && !cfg.refreshToken) {
      throw new ConfigurationError('When using refresh token, a refresh token must be provided');
    }
    if (cfg.exchange === 'external' && !cfg.externalJwt) {
      throw new ConfigurationError('When using external JWT, the jwt must be provided');
    }
    if (!cfg.exchange) {
      throw new ConfigurationError('Invalid oidc configuration');
    }
    this.config = cfg;
    this.cryptoService = cryptoService;
    this.request = request;
    this.baseUrl = rstrip(cfg.oidcOrigin, '/');
    this.tokenEndpoint = cfg.oidcTokenEndpoint || `${this.baseUrl}/protocol/openid-connect/token`;
    this.userInfoEndpoint =
      cfg.oidcUserInfoEndpoint || `${this.baseUrl}/protocol/openid-connect/userinfo`;
    this.signingKey = cfg.signingKey;
    this.nonceCache = nonceCache;
  }

  /**
   * Returns the configured DPoP signing key, throwing if DPoP is enabled but no
   * key has been bound yet. Call only from DPoP-enabled paths.
   *
   * Validation is intentionally at request time rather than construction so the
   * deferred-binding flow keeps working: a client may construct with DPoP
   * enabled and bind the key later via
   * {@link refreshTokenClaimsWithClientPubkeyIfNeeded} (e.g. `opentdf.ts`
   * `ready`), which happens before the first request. All request paths
   * (`info`, `doPost`, `withCreds`) fail here consistently rather than one
   * silently downgrading to a Bearer token.
   */
  private requireSigningKey(): KeyPair {
    if (!this.signingKey) {
      throw new ConfigurationError(
        'Client public key was not set via `updateClientPublicKey` or passed in via constructor; required when DPoP is enabled'
      );
    }
    return this.signingKey;
  }

  /**
   * https://connect2id.com/products/server/docs/api/userinfo
   * @param accessToken the current access_token or code
   * @returns
   */
  async info(accessToken: string): Promise<unknown> {
    const origin = new URL(this.userInfoEndpoint).origin;
    const headers = {
      ...this.extraHeaders,
    } as Record<string, string>;
    // Resolve the DPoP signing key up front (throws if DPoP is enabled but no
    // key has been bound); undefined when DPoP is disabled. No silent Bearer
    // downgrade — a misconfigured DPoP client fails consistently with doPost/withCreds.
    const signingKey = this.config.dpopEnabled ? this.requireSigningKey() : undefined;
    headers.Authorization = signingKey ? `DPoP ${accessToken}` : `Bearer ${accessToken}`;
    const get = () => (this.request || fetch)(this.userInfoEndpoint, { headers });

    // On a DPoP-Nonce challenge, re-mint the proof with the server-supplied nonce
    // and retry once (RFC 9449 §9). Non-DPoP requests take the plain path.
    const response = signingKey
      ? await sendWithNonceRetry(this.nonceCache, origin, 'userinfo', async (nonce) => {
          headers.DPoP = await dpopFn(
            signingKey,
            this.cryptoService,
            this.userInfoEndpoint,
            'GET',
            nonce,
            accessToken
          );
          return get();
        })
      : await get();

    if (!response.ok) {
      console.error(await response.text());
      throw new TdfError(
        `auth info fail: GET [${this.userInfoEndpoint}] => ${response.status} ${response.statusText}`
      );
    }

    return (await response.json()) as unknown;
  }

  async doPost(url: string, o: Record<string, string>) {
    const origin = new URL(url).origin;
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    };
    // add DPoP headers if configured. Resolve the signing key up front (throws
    // if DPoP is enabled but no key has been bound); undefined when disabled.
    const signingKey = this.config.dpopEnabled ? this.requireSigningKey() : undefined;
    if (signingKey) {
      // Export opaque public key to PEM format for header
      const publicKeyPem = await this.cryptoService.exportPublicKeyPem(signingKey.publicKey);
      // TODO: Rename to X-OpenTDF-PubKey; requires coordinated change with
      // platform Keycloak mapper (lib/fixtures/keycloak.go `client.publickey`).
      headers['X-VirtruPubKey'] = base64.encode(publicKeyPem);
    }

    const post = () =>
      (this.request || fetch)(url, {
        method: 'POST',
        headers,
        body: qstringify(o),
      });

    if (!signingKey) {
      return post();
    }

    // Handle DPoP-Nonce challenge. RFC 9449 §8: authorization servers return
    // HTTP 400 with error=use_dpop_nonce; §9: resource servers return 401.
    // Either way the retry re-mints the proof around the server-supplied nonce.
    return sendWithNonceRetry(this.nonceCache, origin, 'token endpoint', async (nonce) => {
      headers.DPoP = await dpopFn(signingKey, this.cryptoService, url, 'POST', nonce);
      return post();
    });
  }

  async accessTokenLookup(cfg: OIDCCredentials) {
    let body;
    switch (cfg.exchange) {
      case 'client':
        body = {
          grant_type: 'client_credentials',
          client_id: cfg.clientId,
          client_secret: cfg.clientSecret,
        };
        break;
      case 'external':
        body = {
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: cfg.externalJwt,
          subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
          audience: cfg.clientId,
          client_id: cfg.clientId,
        };
        break;
      case 'refresh':
        body = {
          grant_type: 'refresh_token',
          refresh_token: cfg.refreshToken,
          client_id: cfg.clientId,
        };
        break;
    }
    const response = await this.doPost(this.tokenEndpoint, body);
    if (!response.ok) {
      console.error(await response.text());
      throw new TdfError(
        `token/code exchange fail: POST [${this.tokenEndpoint}] => ${response.status} ${response.statusText}`
      );
    }
    return (await response.json()) as AccessTokenResponse;
  }

  /**
   * Gets an access token; operates lazily/cached, with an optional check for freshness.
   *
   * Freshness is determined locally from the token's `exp` claim (or the OAuth
   * `expires_in` from the token response) — no network round trip. This replaces an
   * earlier scheme that validated cached tokens against the OIDC `userinfo` endpoint.
   * @param validate if we should check that any cached access token is still fresh
   *   before returning it; when false, a cached token is returned regardless of expiry
   * @returns
   */
  async get(validate = true): Promise<string> {
    if (this.data?.access_token && (!validate || !isTokenExpired(this.cachedExpiry))) {
      return this.data.access_token;
    }

    // Dedupe concurrent refreshes so a burst of requests triggers one exchange.
    if (this.inFlight) {
      return this.inFlight;
    }

    this.inFlight = (async () => {
      try {
        if (this.data?.refresh_token) {
          // Prefer the latest refresh_token if present over creds passed in
          // to constructor
          this.config = {
            ...this.config,
            exchange: 'refresh',
            refreshToken: this.data.refresh_token,
          };
        }
        delete this.data;

        const tokenResponse = (this.data = await this.accessTokenLookup(this.config));
        this.cachedExpiry = resolveTokenExpiry(
          tokenResponse.access_token,
          tokenResponse.expires_in
        );
        return tokenResponse.access_token;
      } finally {
        delete this.inFlight;
      }
    })();

    return this.inFlight;
  }

  /**
   * A TDF client MUST call this method whenever it wants to bind a new ephemeral
   * signing key (e.g. when setting the keypair after constructing the object).
   *
   * It records the new signing key and, when DPoP is enabled, invalidates the
   * cached token so the next `get()` obtains a token bound to the new key. It is
   * a no-op when the key is unchanged and a token is already cached; it does not
   * itself contact the auth server.
   */
  async refreshTokenClaimsWithClientPubkeyIfNeeded(signingKey: KeyPair): Promise<void> {
    await Promise.resolve();
    // If we already have a token, and the pubkey is unchanged,
    // we can keep the cached token - otherwise drop it so the next `get()`
    // refetches a token bound to the new public key.
    if (this.data?.access_token && signingKey === this.signingKey) {
      return;
    }
    this.signingKey = signingKey;
    // A DPoP-bound token (cnf.jkt) is tied to a specific key, so rotating the
    // signing key invalidates any cached token. Non-DPoP tokens are key-
    // independent and can stay cached across a key change.
    if (this.config.dpopEnabled) {
      delete this.data;
      delete this.cachedExpiry;
      delete this.inFlight;
    }
  }

  /**
   * Converts included refresh token or external JWT for a new one.
   */
  async exchangeForRefreshToken(): Promise<string> {
    const cfg = this.config;
    if (cfg.exchange != 'external' && cfg.exchange != 'refresh') {
      throw new ConfigurationError('no refresh token provided!');
    }
    const tokenResponse = (this.data = await this.accessTokenLookup(this.config));
    if (!tokenResponse.refresh_token) {
      console.log('No refresh_token returned');
      return (
        (cfg.exchange == 'refresh' && cfg.refreshToken) ||
        (cfg.exchange == 'external' && cfg.externalJwt) ||
        ''
      );
    }
    // Prefer the latest refresh_token if present over creds passed in
    // to constructor
    this.config = {
      ...this.config,
      exchange: 'refresh',
      refreshToken: tokenResponse.refresh_token,
    };
    return tokenResponse.access_token;
  }

  async withCreds(httpReq: HttpRequest): Promise<HttpRequest> {
    // Resolve the DPoP signing key up front (throws if DPoP is enabled but no
    // key has been bound); undefined when DPoP is disabled.
    const signingKey = this.config.dpopEnabled ? this.requireSigningKey() : undefined;
    const accessToken = await this.get();
    if (signingKey) {
      const origin = toOrigin(httpReq.url);
      const htu = httpReq.dpopHtu ?? (origin ? fullDPoPHTU(httpReq.url) : httpReq.url);
      const cachedNonce = origin ? this.nonceCache.get(origin) : undefined;
      const dpopToken = await dpopFn(
        signingKey,
        this.cryptoService,
        htu,
        httpReq.method,
        cachedNonce,
        accessToken
      );
      // TODO: Consider: only set DPoP if cnf.jkt is present in access token?
      return withHeaders(httpReq, { Authorization: `DPoP ${accessToken}`, DPoP: dpopToken });
    }
    return withHeaders(httpReq, { Authorization: `Bearer ${accessToken}` });
  }
}
