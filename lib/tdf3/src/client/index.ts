import { v4 } from 'uuid';
import { keyMiddleware as defaultKeyMiddleware, streamToBuffer } from '../utils/index.js';
import { base64 } from '../../../src/encodings/index.js';
import {
  assertKeyAccessObjects,
  buildKeyAccess,
  decryptStreamFrom,
  type EncryptConfiguration,
  fetchKasPublicKey,
  isRootIntegrityAlgorithm,
  isSegmentIntegrityAlgorithm,
  loadTDFStream,
  ROOT_INTEGRITY_ALGORITHM,
  SEGMENT_INTEGRITY_ALGORITHM,
  validatePolicyObject,
  writeStream,
} from '../tdf.js';
import { unwrapHtml } from '../utils/unwrap.js';
import { OIDCRefreshTokenProvider } from '../../../src/auth/oidc-refreshtoken-provider.js';
import { OIDCExternalJwtProvider } from '../../../src/auth/oidc-externaljwt-provider.js';
import { type AuthProvider, HttpRequest, withHeaders } from '../../../src/auth/auth.js';
import { type AuthConfig } from '../../../src/auth/interceptors.js';
import { type Interceptor } from '@connectrpc/connect';
import { getPlatformUrlFromKasEndpoint, rstrip, validateSecureUrl } from '../../../src/utils.js';

import {
  type DecryptParams,
  DecryptParamsBuilder,
  type DecryptSource,
  DEFAULT_SEGMENT_SIZE,
  type EncryptParams,
  EncryptParamsBuilder,
  type Scope,
} from './builders.js';
import type { DecoratedReadableStream } from './DecoratedReadableStream.js';
import {
  fetchKeyAccessServersWithCache,
  type KasAllowListCache,
  type KasPublicKeyInfo,
  OriginAllowList,
} from '../../../src/access.js';
import { ConfigurationError } from '../../../src/errors.js';
import { fetchKasBasePubKey } from '../../../src/access/access-rpc.js';
import { AesGcmCipher } from '../ciphers/aes-gcm-cipher.js';
import {
  isEcKeyAlgorithm,
  isMlKemKeyAlgorithm,
  isRsaKeyAlgorithm,
  type CryptoService,
  type KeyPair,
  type SymmetricKey,
} from '../crypto/declarations.js';
import * as defaultCryptoService from '../crypto/index.js';
import {
  type AttributeObject,
  type KeyAccessType,
  type Policy,
  SplitKey,
} from '../models/index.js';
import { plan } from '../../../src/policy/granter.js';
import { attributeFQNsAsKeyMappings } from '../../../src/policy/api.js';
import { type Chunker, fromBuffer, fromSource } from '../../../src/seekable.js';
import { Algorithm, type SimpleKasKey } from '../../../src/platform/policy/objects_pb.js';
import { effectiveKasKeys } from '../../../src/policy/kas-keys.js';

/** Resolve the optional caller guard without imposing an SDK-specific size ceiling. */
export function effectiveByteLimit(byteLimit?: number): number {
  return byteLimit === undefined || byteLimit <= 0 || byteLimit > Number.MAX_SAFE_INTEGER
    ? Number.MAX_SAFE_INTEGER
    : byteLimit;
}

// No default config for now. Delegate to Virtru wrapper for endpoints.
const defaultClientConfig = { oidcOrigin: '', cryptoService: defaultCryptoService };

const getFirstTwoBytes = async (chunker: Chunker) => new TextDecoder().decode(await chunker(0, 2));

async function algorithmFromPEM(pem: string, cryptoService: CryptoService) {
  const keyInfo = await cryptoService.parsePublicKeyPem(pem);
  return keyInfo.algorithm;
}

// Convert a PEM string to KasPublicKeyInfo
export const resolveKasInfo = async (
  pem: string,
  uri: string,
  cryptoService: CryptoService,
  kid?: string
): Promise<KasPublicKeyInfo> => {
  const keyInfo = await cryptoService.parsePublicKeyPem(pem);
  return {
    publicKey: pem,
    url: uri,
    algorithm: keyInfo.algorithm,
    kid: kid,
  };
};

const makeChunkable = async (source: DecryptSource) => {
  if (!source) {
    throw new ConfigurationError('invalid source');
  }
  // dump stream to buffer
  // we don't support streams anyways (see zipreader.js)
  let initialChunker: Chunker;
  let buf = null;
  switch (source.type) {
    case 'stream':
      buf = await streamToBuffer(source.location);
      initialChunker = fromBuffer(buf);
      break;
    case 'buffer':
      buf = source.location;
      initialChunker = fromBuffer(buf);
      break;
    case 'chunker':
      initialChunker = source.location;
      break;
    default:
      initialChunker = await fromSource(source);
  }

  const magic: string = await getFirstTwoBytes(initialChunker);
  // Pull first two bytes from source.
  if (magic === 'PK') {
    return initialChunker;
  }
  // Unwrap if it's html.
  // If NOT zip (html), convert/dump to buffer, unwrap, and continue.
  const htmlBuf = buf ?? (await initialChunker());
  const zipBuf = unwrapHtml(htmlBuf);
  return fromBuffer(zipBuf);
};

export interface ClientConfig {
  cryptoService?: CryptoService;
  /// oauth client id; used to generate oauth authProvider
  clientId?: string;
  dpopEnabled?: boolean;
  dpopKeys?: Promise<KeyPair>;
  kasEndpoint: string;
  /**
   * Service to use to look up ABAC. Used during autoconfigure. Defaults to
   * kasEndpoint without the trailing `/kas` path segment, if present.
   */
  policyEndpoint?: string;
  /**
   * List of allowed KASes to connect to for rewrap requests.
   * Defaults to `[]`.
   */
  allowedKases?: string[];
  /**
   * List of obligation value FQNs in platform policy that can be fulfilled
   * by the PEP handling this client (i.e. 'https://example.com/obl/drm/value/mask').
   * Defaults to '[]'.
   */
  fulfillableObligationFQNs?: string[];
  // Platform URL to use to lookup allowed KASes when allowedKases is empty
  platformUrl?: string;
  ignoreAllowList?: boolean;
  easEndpoint?: string;
  // DEPRECATED Ignored
  keyRewrapEndpoint?: string;
  // DEPRECATED Ignored
  keyUpsertEndpoint?: string;
  refreshToken?: string;
  kasPublicKey?: string;
  oidcOrigin?: string;
  externalJwt?: string;
  /** @deprecated since 0.14.0. Use `interceptors` instead. */
  authProvider?: AuthProvider;
  /** Connect RPC interceptors for authentication. Preferred over authProvider. */
  interceptors?: Interceptor[];
  readerUrl?: string;
  entityObjectEndpoint?: string;
  fileStreamServiceWorker?: string;
  progressHandler?: (bytesProcessed: number) => void;
}

/*
 * Extract a keypair provided as part of the options dict.
 * Default to using the clientwide keypair, generating one if necessary.
 *
 * Additionally, update the auth injector with the (potentially new) pubkey
 */
export async function createSessionKeys({
  authProvider,
  cryptoService,
  dpopKeys,
}: {
  authProvider?: AuthProvider;
  cryptoService: CryptoService;
  dpopKeys?: Promise<KeyPair>;
}): Promise<KeyPair> {
  let signingKeys: KeyPair;
  if (dpopKeys) {
    signingKeys = await dpopKeys;
  } else {
    // generateSigningKeyPair returns opaque KeyPair
    signingKeys = await cryptoService.generateSigningKeyPair();
  }

  // This will contact the auth server and forcibly refresh the auth token claims,
  // binding the token and the (new) pubkey together.
  if (authProvider) {
    await authProvider?.updateClientPublicKey(signingKeys);
  }
  return signingKeys;
}

/*
 * Create a policy object for an encrypt operation.
 */
function asPolicy(scope: Scope): Policy {
  if (scope.policyObject) {
    // use the client override if provided
    return scope.policyObject;
  }
  const policyId = scope.policyId ?? v4();
  let dataAttributes: AttributeObject[];
  if (scope.attributeValues) {
    dataAttributes = scope.attributeValues
      .filter(({ fqn }) => !!fqn)
      .map(({ fqn }): AttributeObject => {
        return { attribute: fqn };
      });
  } else {
    dataAttributes = (scope.attributes ?? []).map((attribute) =>
      typeof attribute === 'string' ? { attribute } : attribute
    );
  }
  return {
    uuid: policyId,
    body: {
      dataAttributes,
      dissem: scope.dissem ?? [],
    },
  };
}

type KasKeyInfoCache = [
  ...Parameters<typeof fetchKasPublicKey>,
  keyInfoPromise: ReturnType<typeof fetchKasPublicKey>,
][];

export function findEntryInCache(
  cache: KasKeyInfoCache,
  ...params: Parameters<typeof fetchKasPublicKey>
) {
  const [wantedKas, wantedAlgorithm, wantedKid] = params;
  for (const item of cache) {
    const [itemKas, itemAlgorithm, itemKid, itemKeyInfoPromise] = item;
    if (itemKas !== wantedKas) {
      continue;
    }
    // This makes undefined only match with undefined (base key).
    // We could potentially consider any key a match if undefined algorithm?
    if (itemAlgorithm !== wantedAlgorithm) {
      continue;
    }
    if (wantedKid && itemKid !== wantedKid) {
      continue;
    }
    return itemKeyInfoPromise;
  }
  return null;
}

const fetchKasKeyWithCache = (
  cache: KasKeyInfoCache,
  ...params: Parameters<typeof fetchKasPublicKey>
): ReturnType<typeof fetchKasPublicKey> => {
  const cachedEntry = findEntryInCache(cache, ...params);
  if (cachedEntry !== null) {
    return cachedEntry;
  }
  const keyInfoPromise = fetchKasPublicKey(...params);
  cache.push([...params, keyInfoPromise]);
  return keyInfoPromise;
};

export function algorithmEnumValueToString(algorithmEnumValue: Algorithm) {
  switch (algorithmEnumValue) {
    case Algorithm.RSA_2048:
      return 'rsa:2048';
    case Algorithm.RSA_4096:
      return 'rsa:4096';
    case Algorithm.EC_P256:
      return 'ec:secp256r1';
    case Algorithm.EC_P384:
      return 'ec:secp384r1';
    case Algorithm.EC_P521:
      return 'ec:secp521r1';
    case Algorithm.MLKEM_768:
      return 'mlkem:768';
    case Algorithm.MLKEM_1024:
      return 'mlkem:1024';
    case Algorithm.UNSPECIFIED:
      // Not entirely sure undefined is correct here, but since we need to generate a key for our cache
      // synchonously, it seems to be the best approach for now.
      return undefined;
    default:
      return undefined;
  }
}

const putKasKeyIntoCache = (
  cache: KasKeyInfoCache,
  kasKey: Omit<SimpleKasKey, 'publicKey'> & {
    publicKey: Exclude<SimpleKasKey['publicKey'], undefined>;
  },
  cryptoService: CryptoService
): ReturnType<typeof fetchKasPublicKey> => {
  const algorithmString = algorithmEnumValueToString(kasKey.publicKey.algorithm);
  const cachedEntry = findEntryInCache(cache, kasKey.kasUri, algorithmString, kasKey.publicKey.kid);
  if (cachedEntry) {
    return cachedEntry;
  }
  const keyInfoPromise = (async function () {
    const keyInfo = await cryptoService.parsePublicKeyPem(kasKey.publicKey.pem);
    return {
      algorithm: keyInfo.algorithm,
      kid: kasKey.publicKey.kid,
      publicKey: kasKey.publicKey.pem,
      url: kasKey.kasUri,
    };
  })();
  cache.push([kasKey.kasUri, algorithmString, kasKey.publicKey.kid, keyInfoPromise]);
  return keyInfoPromise;
};

export class Client {
  readonly cryptoService: CryptoService;

  /**
   * Default kas endpoint, if present. Required for encrypt.
   */
  readonly kasEndpoint: string;

  /**
   * Policy service endpoint, if present.
   * Required for autoconfiguration with ABAC.
   */
  // Assigned when configured; the absent case historically had no own property.
  readonly policyEndpoint!: string;

  /**
   * List of allowed KASes to connect to for rewrap requests.
   * Defaults to `[this.kasEndpoint]`.
   */
  readonly allowedKases?: OriginAllowList;

  /**
   * List of obligation value FQNs in platform policy that can be fulfilled
   * by the PEP utilizing this client (i.e. 'https://example.com/obl/drm/value/mask').
   * Defaults to '[]'. Currently set per Client and not per TDF.
   */
  readonly fulfillableObligationFQNs: string[];

  /**
   * URL of the platform, required to fetch list of allowed KASes when allowedKases is empty
   */
  readonly platformUrl?: string;

  readonly kasKeyInfoCache: KasKeyInfoCache = [];

  readonly kasAllowListCache: KasAllowListCache = new Map();

  readonly easEndpoint?: string;

  readonly clientId?: string;

  /**
   * Resolved auth configuration. Set once in the constructor from either
   * authProvider or interceptors. Threaded through all internal layers.
   */
  readonly auth?: AuthConfig;

  readonly readerUrl?: string;

  readonly fileStreamServiceWorker?: string;

  /**
   * Session binding keys. Used for DPoP and signed request bodies.
   */
  readonly dpopKeys: Promise<KeyPair>;

  readonly dpopEnabled: boolean;

  readonly clientConfig: ClientConfig;

  /**
   * An abstraction for protecting and accessing data using TDF3 services.
   * @param {Object} [config.keypair] - keypair generated for signing. Optional, will be generated by sdk if not passed
   * @param {String} [config.clientId]
   * @param {String} [config.kasEndpoint] - Key Access Server url
   * @param {String} [config.refreshToken] - After logging in to browser OIDC interface user
   * receives fresh token that needed by SDK for auth needs
   * @param {String} [config.externalJwt] - JWT from external authority (eg Google)
   * @param {String} [config.oidcOrigin] - Endpoint of authentication service
   */
  constructor(config: ClientConfig) {
    const clientConfig = { ...defaultClientConfig, ...config };
    this.cryptoService = clientConfig.cryptoService;
    this.dpopEnabled = !!(clientConfig.dpopEnabled || clientConfig.dpopKeys);

    if (clientConfig.readerUrl) this.readerUrl = clientConfig.readerUrl;

    if (clientConfig.kasEndpoint) {
      this.kasEndpoint = clientConfig.kasEndpoint;
    } else {
      // handle Deprecated `kasRewrapEndpoint` parameter
      if (!clientConfig.keyRewrapEndpoint) {
        throw new ConfigurationError('KAS definition not found');
      }
      this.kasEndpoint = clientConfig.keyRewrapEndpoint.replace(/\/rewrap$/, '');
    }
    this.kasEndpoint = rstrip(this.kasEndpoint, '/');

    if (!validateSecureUrl(this.kasEndpoint)) {
      throw new ConfigurationError(`Invalid KAS endpoint [${this.kasEndpoint}]`);
    }

    if (config.platformUrl) {
      this.platformUrl = config.platformUrl;
    }

    if (clientConfig.policyEndpoint) {
      this.policyEndpoint = getPlatformUrlFromKasEndpoint(clientConfig.policyEndpoint);
    }

    const kasOrigin = new URL(this.kasEndpoint).origin;
    if (clientConfig.allowedKases) {
      this.allowedKases = new OriginAllowList(
        clientConfig.allowedKases,
        !!clientConfig.ignoreAllowList
      );
      if (!this.allowedKases.allows(kasOrigin)) {
        // TODO PR: ask if in this cases it makes more sense to add defaultKASEndpoint to the allow list if the allowList is not empty but doesn't have the defaultKas
        throw new ConfigurationError(
          `Invalid KAS endpoint [${this.kasEndpoint}]. When allowedKases is set, defaultKASEndpoint needs to be in the allow list`
        );
      }
    }

    this.fulfillableObligationFQNs = config.fulfillableObligationFQNs?.length
      ? config.fulfillableObligationFQNs
      : [];

    if (clientConfig.easEndpoint) {
      this.easEndpoint = clientConfig.easEndpoint;
    }

    this.clientConfig = clientConfig;

    // Resolve auth once at the boundary. Internally, only `this.auth` is used.
    let authProvider = config.authProvider;
    this.clientId = clientConfig.clientId;
    if (!authProvider && !config.interceptors?.length) {
      if (!clientConfig.clientId) {
        throw new ConfigurationError(
          'Client ID, custom AuthProvider, or interceptors must be defined'
        );
      }

      //Are we exchanging a refreshToken for a bearer token (normal AuthCode browser auth flow)?
      //If this is a browser context, we expect the caller to handle the initial
      //browser-based OIDC login and authentication process against the OIDC endpoint using their chosen method,
      //and provide us with a valid refresh token/clientId obtained from that process.
      if (clientConfig.refreshToken) {
        authProvider = new OIDCRefreshTokenProvider(
          {
            clientId: clientConfig.clientId,
            refreshToken: clientConfig.refreshToken,
            oidcOrigin: clientConfig.oidcOrigin,
          },
          this.cryptoService
        );
      } else if (clientConfig.externalJwt) {
        //Are we exchanging a JWT previously issued by a trusted external entity (e.g. Google) for a bearer token?
        authProvider = new OIDCExternalJwtProvider(
          {
            clientId: clientConfig.clientId,
            externalJwt: clientConfig.externalJwt,
            oidcOrigin: clientConfig.oidcOrigin,
          },
          this.cryptoService
        );
      }
    }

    // Resolve to AuthConfig: interceptors take precedence over authProvider.
    if (config.interceptors?.length) {
      this.auth = { interceptors: config.interceptors };
    } else if (authProvider) {
      this.auth = authProvider;
    }

    if (config.interceptors?.length && !authProvider) {
      // Interceptor path: no updateClientPublicKey needed.
      // Still need dpopKeys for request body signing (reqSignature).
      this.dpopKeys = clientConfig.dpopKeys ?? this.cryptoService.generateSigningKeyPair();
    } else {
      this.dpopKeys = createSessionKeys({
        authProvider,
        cryptoService: this.cryptoService,
        dpopKeys: clientConfig.dpopKeys,
      });
    }
  }

  /** Necessary only for testing. A dependency-injection approach should be preferred, but that is difficult currently */
  _doFetchKasKeyWithCache(
    ...params: Parameters<typeof fetchKasKeyWithCache>
  ): ReturnType<typeof fetchKasKeyWithCache> {
    return fetchKasKeyWithCache(...params);
  }

  /**
   * Encrypt plaintext into TDF ciphertext. One of the core operations of the Virtru SDK.
   *
   * @param scope dissem and attributes for constructing the policy
   * @param source source object of unencrypted data
   * @param [autoconfigure] If we should use scope.attributes to configure KAOs
   * @param [metadata] Additional non-secret data to store with the TDF
   * @param [opts] Test only
   * @param [mimeType] mime type of source. defaults to `unknown`
   * @param [windowSize] - segment size in bytes. Defaults to 2 MiB (2,097,152 bytes).
   * @param [keyMiddleware] - function that handle keys
   * @param [streamMiddleware] - function that handle stream
   * @param [eo] - (deprecated) entity object
   * @return a {@link https://nodejs.org/api/stream.html#stream_class_stream_readable|Readable} a new stream containing the TDF ciphertext
   */
  async encrypt(opts: EncryptParams): Promise<DecoratedReadableStream> {
    if (opts.offline === false) {
      throw new ConfigurationError('online mode not supported');
    }
    if (opts.asHtml) {
      throw new ConfigurationError('html mode not supported');
    }
    const dpopKeys = await this.dpopKeys;
    const {
      autoconfigure,
      metadata,
      mimeType = 'unknown',
      windowSize = DEFAULT_SEGMENT_SIZE,
      keyMiddleware: keyMiddlewareOpt,
      splitPlan: preconfiguredSplitPlan,
      streamMiddleware = async (stream: DecoratedReadableStream) => {
        await Promise.resolve();
        return stream;
      },
      tdfSpecVersion,
      wrappingKeyAlgorithm,
      rootIntegrityAlgorithm = ROOT_INTEGRITY_ALGORITHM,
      segmentIntegrityAlgorithm = SEGMENT_INTEGRITY_ALGORITHM,
    } = opts;
    if (!isRootIntegrityAlgorithm(rootIntegrityAlgorithm)) {
      throw new ConfigurationError(
        `unsupported root integrity algorithm [${String(rootIntegrityAlgorithm)}]; only [${ROOT_INTEGRITY_ALGORITHM}] is supported`
      );
    }
    if (!isSegmentIntegrityAlgorithm(segmentIntegrityAlgorithm)) {
      throw new ConfigurationError(
        `unsupported segment integrity algorithm [${String(segmentIntegrityAlgorithm)}]`
      );
    }
    const keyMiddleware = keyMiddlewareOpt ?? (() => defaultKeyMiddleware(this.cryptoService));
    const scope = opts.scope ?? { attributes: [], dissem: [] };
    // An empty split plan cannot bypass autoconfiguration.
    const useAutoconfigure = !!autoconfigure && !preconfiguredSplitPlan?.length;

    // Explicit split plans may resolve their keys from the supplied values.
    // Autoconfiguration validates and caches effective mappings below instead.
    if (!useAutoconfigure) {
      for (const attributeValue of scope.attributeValues || []) {
        for (const kasKey of attributeValue.kasKeys) {
          if (kasKey.publicKey === undefined) continue;
          await putKasKeyIntoCache(
            this.kasKeyInfoCache,
            {
              // TypeScript is silly and cannot infer that publicKey is not undefined, without re-referencing it like this, even though we checked already.
              ...kasKey,
              publicKey: kasKey.publicKey,
            },
            this.cryptoService
          );
        }
      }
    }

    // A partial set of explicit values must not omit requested attributes from
    // the policy. Preserve policyObject overrides and the existing complete case.
    const hasPartialValues =
      useAutoconfigure &&
      scope.attributeValues &&
      scope.attributes?.some((attribute) => {
        const fqn = typeof attribute === 'string' ? attribute : attribute.attribute;
        return !scope.attributeValues?.some((value) => value.fqn === fqn);
      });
    const policyObject = asPolicy(
      hasPartialValues ? { ...scope, attributeValues: undefined } : scope
    );
    validatePolicyObject(policyObject);

    const splitPlan: {
      kas: string;
      kid?: string;
      pem: string;
      sid?: string;
    }[] = [];
    if (preconfiguredSplitPlan && !useAutoconfigure) {
      for (const preconfiguredSplit of preconfiguredSplitPlan) {
        // A specific KID can use complete caller-supplied material directly when
        // no algorithm was requested, without an implicit public-key lookup.
        const suppliedKey =
          !wrappingKeyAlgorithm && preconfiguredSplit.kid
            ? scope.attributeValues
                ?.flatMap(effectiveKasKeys)
                .find(
                  (key) =>
                    key.kasUri === preconfiguredSplit.kas &&
                    key.publicKey?.kid === preconfiguredSplit.kid &&
                    !!key.publicKey?.pem
                )
            : undefined;
        const kasPublicKeyInfo = suppliedKey?.publicKey
          ? await resolveKasInfo(
              suppliedKey.publicKey.pem,
              suppliedKey.kasUri,
              this.cryptoService,
              suppliedKey.publicKey.kid
            )
          : await this._doFetchKasKeyWithCache(
              this.kasKeyInfoCache,
              preconfiguredSplit.kas,
              wrappingKeyAlgorithm,
              preconfiguredSplit.kid
            );
        splitPlan.push({
          kas: kasPublicKeyInfo.url,
          kid: kasPublicKeyInfo.kid,
          pem: kasPublicKeyInfo.publicKey,
          sid: preconfiguredSplit.sid,
        });
      }
    } else if (useAutoconfigure) {
      const attributeValues = [...(scope.attributeValues ?? [])];
      const attributes = scope.attributes ?? attributeValues.map(({ fqn }) => fqn);
      const attributeFQNs = attributes.map((attribute) =>
        typeof attribute === 'string' ? attribute : attribute.attribute
      );
      const fqnsWithoutValues = attributeFQNs.filter((fqn) =>
        attributeValues.every((av) => av.fqn !== fqn)
      );

      if (fqnsWithoutValues.length) {
        // Hydrate missing avs from policy endpoint given the fqns
        if (!this.platformUrl) {
          throw new ConfigurationError('platformUrl not set in TDF3 Client constructor');
        }
        if (!this.auth) {
          throw new ConfigurationError('AuthProvider or interceptors required for autoconfigure');
        }
        const fetchedFQNValues = await attributeFQNsAsKeyMappings(
          this.platformUrl,
          this.auth,
          ...fqnsWithoutValues
        );
        fetchedFQNValues.forEach((fetchedValue) => {
          attributeValues.push(fetchedValue);
        });
      }

      const hasAllFQNs = attributeFQNs.every((fqn) =>
        attributeValues.some((attributeValue) => attributeValue.fqn === fqn)
      );
      if (attributeFQNs.length != attributeValues.length || !hasAllFQNs) {
        throw new ConfigurationError(
          `Attribute mismatch between [${attributeFQNs.join(', ')}] and explicit values ${JSON.stringify(
            attributeValues.map(({ fqn }) => fqn)
          )}`
        );
      }

      // A missing mapping is represented by the platform Base Key before planning,
      // so every value still participates in its attribute's boolean rule.
      let baseKey: SimpleKasKey | undefined;
      const getBaseKey = async (): Promise<SimpleKasKey> => {
        if (baseKey) return baseKey;
        try {
          const info = await fetchKasBasePubKey(
            this.platformUrl ?? opts.defaultKASEndpoint ?? this.kasEndpoint
          );
          if (
            !info.url ||
            typeof info.kid !== 'string' ||
            !info.kid.trim() ||
            !info.publicKey ||
            !validateSecureUrl(info.url)
          ) {
            throw new Error('Incomplete or invalid Base Key');
          }
          // Reject malformed URLs and PEMs rather than creating unusable KAOs.
          new URL(info.url);
          await algorithmFromPEM(info.publicKey, this.cryptoService);
          baseKey = {
            $typeName: 'policy.SimpleKasKey',
            kasId: '',
            kasUri: info.url,
            publicKey: {
              $typeName: 'policy.SimpleKasPublicKey',
              algorithm: Algorithm.UNSPECIFIED,
              kid: info.kid,
              pem: info.publicKey,
            },
          };
          return baseKey;
        } catch (error) {
          throw new ConfigurationError(
            'No usable key mappings or WellKnown Base Key; configure key mappings or a valid platform Base Key',
            error instanceof Error ? error : undefined
          );
        }
      };

      const plannedValues = [];
      for (const attributeValue of attributeValues) {
        const keys = effectiveKasKeys(attributeValue);
        if (!keys.length) {
          plannedValues.push({ ...attributeValue, kasKeys: [await getBaseKey()] });
          continue;
        }
        for (const kasKey of keys) {
          if (!kasKey.kasUri || !kasKey.publicKey?.kid || !kasKey.publicKey.pem) {
            throw new ConfigurationError(
              `Incomplete key mappings for [${attributeValue.fqn}]; configure complete key mappings or remove them to use the Base Key`
            );
          }
          await putKasKeyIntoCache(
            this.kasKeyInfoCache,
            { ...kasKey, publicKey: kasKey.publicKey },
            this.cryptoService
          );
        }
        plannedValues.push(attributeValue);
      }

      if (!plannedValues.length) {
        const key = await getBaseKey();
        splitPlan.push({ kas: key.kasUri, kid: key.publicKey!.kid, pem: key.publicKey!.pem });
      } else {
        for (const item of plan(plannedValues)) {
          // plan() returns mapped key holders only; their material is already complete.
          const kas = item.kas;
          splitPlan.push({ kas: kas.kasUri, kid: kas.kid, pem: kas.pem, sid: item.sid });
        }
        if (!splitPlan.length) {
          throw new ConfigurationError('Unable to plan key mappings or Base Key for attributes');
        }
      }
    }

    // TODO: Refactor underlying builder to remove some of this unnecessary config.

    const byteLimit = effectiveByteLimit(opts.byteLimit);
    const encryptionInformation = new SplitKey(new AesGcmCipher(this.cryptoService));
    if (splitPlan.length === 0) {
      const kasPublicKeyInfo = await this._doFetchKasKeyWithCache(
        this.kasKeyInfoCache,
        opts.defaultKASEndpoint ?? this.kasEndpoint,
        wrappingKeyAlgorithm,
        undefined
      );
      splitPlan.push({
        kas: kasPublicKeyInfo.url,
        kid: kasPublicKeyInfo.kid,
        pem: kasPublicKeyInfo.publicKey,
      });
    }
    encryptionInformation.keyAccess = await Promise.all(
      splitPlan.map(async ({ kas, kid, pem, sid }) => {
        const algorithm = await algorithmFromPEM(pem, this.cryptoService);
        if (wrappingKeyAlgorithm && algorithm !== wrappingKeyAlgorithm) {
          console.warn(
            `Mismatched wrapping key algorithm: [${algorithm}] is not requested type, [${wrappingKeyAlgorithm}]`
          );
        }
        let type: KeyAccessType;
        if (isRsaKeyAlgorithm(algorithm)) {
          type = 'wrapped';
        } else if (isEcKeyAlgorithm(algorithm)) {
          type = 'ec-wrapped';
        } else if (isMlKemKeyAlgorithm(algorithm)) {
          type = 'mlkem-wrapped';
        } else {
          throw new ConfigurationError(`Unsupported algorithm ${String(algorithm)}`);
        }
        return buildKeyAccess({
          alg: algorithm,
          type,
          url: kas,
          kid: kid,
          publicKey: pem,
          metadata,
          sid,
          cryptoService: this.cryptoService,
        });
      })
    );
    const { keyForEncryption, keyForManifest } = await keyMiddleware();
    const ecfg: EncryptConfiguration = {
      allowList: this.allowedKases,
      byteLimit,
      cryptoService: this.cryptoService,
      dpopKeys,
      encryptionInformation,
      segmentSizeDefault: windowSize,
      rootIntegrityAlgorithm,
      segmentIntegrityAlgorithm,
      contentStream: opts.source,
      mimeType,
      policy: policyObject,
      auth: this.auth,
      progressHandler: this.clientConfig.progressHandler,
      keyForEncryption,
      keyForManifest,
      assertionConfigs: opts.assertionConfigs,
      systemMetadataAssertion: opts.systemMetadataAssertion,
      tdfSpecVersion,
    };

    return streamMiddleware(await writeStream(ecfg));
  }

  /**
   * Decrypt TDF ciphertext into plaintext. One of the core operations of the Virtru SDK.
   *
   * @param params keyMiddleware fucntion to process key
   * @param params streamMiddleware fucntion to process streamMiddleware
   * @param params.source A data stream object, one of remote, stream, buffer, etc. types.
   * @param params.eo Optional entity object (legacy AuthZ)
   * @param params.assertionVerificationKeys Optional verification keys for assertions.
   * @param params.fulfillableObligationFQNs Optional fulfillable obligation value FQNs (overrides those on the Client)
   * @param params.range Optional byte range of the decrypted data to return; only the segments it needs are fetched
   * @return a {@link https://nodejs.org/api/stream.html#stream_class_stream_readable|Readable} stream containing the decrypted plaintext.
   * @see DecryptParamsBuilder
   */
  async decrypt({
    source,
    allowList,
    keyMiddleware = async (key: SymmetricKey) => {
      await Promise.resolve();
      return key;
    },
    streamMiddleware = async (stream: DecoratedReadableStream) => {
      await Promise.resolve();
      return stream;
    },
    assertionVerificationKeys,
    noVerifyAssertions,
    concurrencyLimit = 1,
    maxConcurrentSegmentBatches,
    range,
    segmentBatchSize,
    wrappingKeyAlgorithm,
    fulfillableObligationFQNs = [],
  }: DecryptParams): Promise<DecoratedReadableStream> {
    const dpopKeys = await this.dpopKeys;
    if (!this.auth) {
      throw new ConfigurationError('AuthProvider or interceptors missing');
    }
    const chunker = await makeChunkable(source);
    // Read the manifest first, so a file that cannot be decrypted is refused
    // before any request to the platform or a KAS.
    const overview = await loadTDFStream(chunker);
    assertKeyAccessObjects(overview.manifest);
    if (!allowList && this.allowedKases) {
      allowList = this.allowedKases;
    } else if (this.platformUrl) {
      allowList = await fetchKeyAccessServersWithCache(
        this.kasAllowListCache,
        this.platformUrl,
        this.auth
      );
    } else {
      throw new ConfigurationError('platformUrl is required when allowedKases is empty');
    }

    const hasEmptyDecryptParamObligationsButGlobal =
      !fulfillableObligationFQNs.length && this.fulfillableObligationFQNs.length;
    if (hasEmptyDecryptParamObligationsButGlobal) {
      fulfillableObligationFQNs = this.fulfillableObligationFQNs;
    }

    // Await in order to catch any errors from this call.
    // TODO: Write error event to stream and don't await.
    return await streamMiddleware(
      await decryptStreamFrom(
        {
          allowList,
          auth: this.auth,
          chunker,
          concurrencyLimit,
          cryptoService: this.cryptoService,
          dpopKeys,
          fileStreamServiceWorker: this.clientConfig.fileStreamServiceWorker,
          keyMiddleware,
          progressHandler: this.clientConfig.progressHandler,
          assertionVerificationKeys,
          maxConcurrentSegmentBatches,
          noVerifyAssertions,
          range,
          segmentBatchSize,
          wrappingKeyAlgorithm,
          fulfillableObligations: fulfillableObligationFQNs,
        },
        overview
      )
    );
  }

  /**
   * Get the unique policyId associated with TDF ciphertext. Useful for managing authorization policies of encrypted data.
   * <br/><br/>
   * The policyId is embedded in the ciphertext so this is a local operation.
   *
   * @param {object} source - Required. TDF data stream,
   * generated using {@link DecryptParamsBuilder#build|DecryptParamsBuilder's build()}.
   * @return {string} - the unique policyId, which can be used for tracking purposes or policy management operations.
   * @see DecryptParamsBuilder
   */
  async getPolicyId({ source }: { source: DecryptSource }) {
    const { manifest } = await loadTDFStream(await makeChunkable(source));
    const policyJson = base64.decode(manifest.encryptionInformation.policy);
    const policy = JSON.parse(policyJson) as { uuid?: string };
    return policy.uuid;
  }

  async loadTDFStream({ source }: { source: DecryptSource }) {
    const chunker = await makeChunkable(source);
    return loadTDFStream(chunker);
  }
}

export type { AuthProvider };

export { DecryptParamsBuilder, EncryptParamsBuilder, HttpRequest, withHeaders };
export type { DecryptSource };
