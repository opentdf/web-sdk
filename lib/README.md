# OpenTDF SDK for Browser Applications

This project presents client code to write and read OpenTDF data formats.

## Usage

### With Interceptors (Recommended)

Use interceptors to provide authentication. The SDK does not manage tokens — you bring your own auth.

```typescript
import { authTokenInterceptor, OpenTDF } from '@opentdf/sdk';

const client = new OpenTDF({
  interceptors: [authTokenInterceptor(() => myAuth.getAccessToken())],
  platformUrl: 'https://platform.example.com',
});

// Encrypt
const cipherText = await client.createTDF({
  source: { type: 'buffer', location: new TextEncoder().encode('hello, world') },
  defaultKASEndpoint: 'https://platform.example.com/kas',
});

// Decrypt
const encrypted = new Uint8Array(await new Response(cipherText).arrayBuffer());
const plainText = await client.read({
  source: { type: 'buffer', location: encrypted },
});
console.log(await new Response(plainText).text()); // "hello, world"
```

The `authTokenInterceptor` takes a function that returns an access token. Your auth library handles token refresh, caching, etc.

For DPoP-bound tokens, use `authTokenDPoPInterceptor`:

```typescript
import { authTokenDPoPInterceptor, OpenTDF } from '@opentdf/sdk';

const dpopInterceptor = authTokenDPoPInterceptor({
  tokenProvider: () => myAuth.getAccessToken(),
});

const client = new OpenTDF({
  interceptors: [dpopInterceptor],
  dpopKeys: dpopInterceptor.dpopKeys,
  platformUrl: 'https://platform.example.com',
});
```

You can also write your own interceptor for full control over request headers:

```typescript
import { type Interceptor } from '@connectrpc/connect';

const myInterceptor: Interceptor = (next) => async (req) => {
  req.header.set('Authorization', `Bearer ${await getToken()}`);
  req.header.set('X-Custom-Header', 'value');
  return next(req);
};

const client = new OpenTDF({
  interceptors: [myInterceptor],
  platformUrl: 'https://platform.example.com',
});
```

### With AuthProvider (Legacy)

The `AuthProvider` pattern is still supported for backwards compatibility.

```typescript
import { AuthProviders, OpenTDF } from '@opentdf/sdk';

const authProvider = await AuthProviders.refreshAuthProvider({
  clientId: 'my-client-id',
  refreshToken: refreshToken,
  oidcOrigin: 'https://keycloak.example.com/auth/realms/my-realm',
});

const client = new OpenTDF({
  authProvider,
  platformUrl: 'https://platform.example.com',
});
```

## Session Encryption Mechanism (Rewrap)

When decrypting via `client.read()` / `client.open()` (`ReadOptions`) or `TDF3Client.decrypt()`
(`DecryptParams`), `sessionEncryptionMechanism` controls the ephemeral key mechanism used to
protect the KAS rewrap response (`mlkem:1024`, `mlkem:768`, `rsa:4096`, `rsa:2048`, or
`ec:secp256r1`):

- **Default (`undefined`):** Always selects `mlkem:1024` across all key access object types. If the
  KAS rejects the ML-KEM `clientPublicKey` with HTTP 400 / `InvalidArgument` (for example, an older
  KAS or one with ML-KEM disabled), or if a custom `CryptoService` does not implement ML-KEM, the
  SDK automatically falls back once to `rsa:4096`.
- **Explicit value:** Disables automatic fallback (fail-closed) and rejects unsupported mechanisms
  with `ConfigurationError`.

```typescript
const plainText = await client.read({
  source: { type: 'buffer', location: encrypted },
  sessionEncryptionMechanism: 'rsa:4096', // omit to use mlkem:1024 with rsa:4096 fallback
});
```

`wrappingKeyAlgorithm` on decrypt options is deprecated in favor of `sessionEncryptionMechanism`
(passing both with different values throws `ConfigurationError`).

## Validate an existing TDF

Use `isValidTdf` before storing or forwarding a TDF. Like the Go SDK's
`IsValidTdf`, it opens the archive, reads the manifest, and validates it against the
lax manifest schema. It accepts a `Uint8Array` or browser `Blob` and returns
a boolean, including support for experimental `mlkem-wrapped` key access:

```typescript
import { isValidTdf } from '@opentdf/sdk';

if (!(await isValidTdf(new Uint8Array(await file.arrayBuffer())))) {
  throw new Error('Invalid TDF');
}
```

Validation does not initialize a client or contact KAS. It does not check the
referenced payload's existence, length, checksums, or cryptographic integrity.
A successful result does not establish decryptability, authorization, or compliance
with a service's policy requirements.

Invalid archives or manifests return `false`. Unexpected errors, including source
read failures, reject the promise. Schema validation loads only when called.
