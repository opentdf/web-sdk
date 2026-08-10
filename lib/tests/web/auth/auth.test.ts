import { assert, expect } from '@esm-bundle/chai';
import { fake } from 'sinon';
import { AccessToken, type AccessTokenResponse } from '../../../src/auth/oidc.js';
import { DefaultCryptoService, generateSigningKeyPair } from '../../../tdf3/src/crypto/index.js';
import type { KeyPair } from '../../../tdf3/src/crypto/declarations.js';
import { OIDCClientCredentialsProvider } from '../../../src/auth/oidc-clientcredentials-provider.js';
import { OIDCRefreshTokenProvider } from '../../../src/auth/oidc-refreshtoken-provider.js';
import { OIDCExternalJwtProvider } from '../../../src/auth/oidc-externaljwt-provider.js';
import { ConfigurationError } from '../../../src/errors.js';

// // const qsparse = (s: string) => Object.fromEntries(new URLSearchParams(s));
const qsparse = (s: string) =>
  [...new URLSearchParams(s).entries()].reduce((o, i) => ({ ...o, [i[0]]: i[1] }), {});

const ok = {
  ok: true,
  redirected: false,
  status: 200,
  statusText: 'ok',
  type: 'basic',
  url: 'about:none',
} as Awaited<ReturnType<typeof fetch>>;

type MockFetch = ((url: RequestInfo | URL, init?: RequestInit) => Promise<Response>) & {
  lastCall: { firstArg: RequestInfo | URL; lastArg: RequestInit };
  callCount: number;
};

function mockFetch(
  r: Partial<AccessTokenResponse> = {},
  {
    ok = true,
    status = 200,
    statusText = 'OK',
  }: { ok?: boolean; status?: number; statusText?: string } = {}
): MockFetch {
  const json = fake.resolves(r);
  const text = fake.resolves(JSON.stringify(r));
  const response = { json, ok, status, statusText, text } as unknown as Response;
  return fake(() => Promise.resolve(response));
}

const errorMessage = (error: unknown): string => {
  if (error instanceof Error) return error.message;
  if (typeof error === 'string') return error;
  return 'Unknown error';
};

// Helper to generate signing keys for tests
async function generateTestSigningKey(): Promise<KeyPair> {
  return generateSigningKeyPair();
}

// Build a minimal unsigned JWT carrying just an `exp` claim (seconds since epoch).
function makeJwt(exp: number): string {
  const b64u = (o: object) =>
    btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${b64u({ alg: 'none' })}.${b64u({ exp })}.sig`;
}

// Due to Jest mocks not working with ESModules currently,
// these tests use poor man's mocking
describe('AccessToken', () => {
  describe('userinfo endpoint', () => {
    it('rejects DPoP without a key before contacting userinfo', async () => {
      const mf = mockFetch();
      const token = new AccessToken(
        {
          exchange: 'client',
          clientId: 'id',
          clientSecret: 'secret',
          oidcOrigin: 'https://auth.invalid',
          dpopEnabled: true,
        },
        DefaultCryptoService,
        mf
      );
      let error: unknown;
      try {
        await token.info('token');
      } catch (e) {
        error = e;
      }
      expect(error).to.be.instanceOf(ConfigurationError);
      expect(errorMessage(error)).to.match(/required when DPoP is enabled/);
      expect(mf.callCount).to.equal(0);
    });
    it('appends Auth header and calls userinfo', async () => {
      const mf = mockFetch({ access_token: 'fdfsdffsdf' });
      const accessToken = new AccessToken(
        {
          oidcOrigin: 'https://auth.invalid/auth/realms/yeet',
          clientId: 'yoo',
          exchange: 'refresh',
          refreshToken: 'ignored',
        },
        DefaultCryptoService,
        mf
      );
      const res = await accessToken.info('fakeToken');
      expect(res).to.have.property('access_token', 'fdfsdffsdf');
      expect(mf.lastCall.firstArg).to.match(
        /\/auth\/realms\/yeet\/protocol\/openid-connect\/userinfo$/
      );
      expect(mf).to.have.nested.property('lastArg.headers.Authorization', 'Bearer fakeToken');
    });
    it('error causes errors', async () => {
      const mf = mockFetch(
        { access_token: 'fdfsdffsdf' },
        { ok: false, status: 401, statusText: 'Unauthorized' }
      );
      const accessToken = new AccessToken(
        {
          exchange: 'client',
          oidcOrigin: 'https://auth.invalid',
          clientId: 'yoo',
          clientSecret: 'asdfa',
        },
        DefaultCryptoService,
        mf
      );
      try {
        await accessToken.info('fakeToken');
        assert.fail();
      } catch (e) {
        expect(errorMessage(e)).to.match(/Unauthorized/);
      }
    });
    it('throws when DPoP is enabled but signingKey is missing (no silent Bearer downgrade)', async () => {
      const mf = mockFetch({ access_token: 'fdfsdffsdf' });
      const accessToken = new AccessToken(
        {
          exchange: 'refresh',
          oidcOrigin: 'https://auth.invalid/auth/realms/yeet',
          clientId: 'yoo',
          refreshToken: 'ignored',
          dpopEnabled: true,
        },
        DefaultCryptoService,
        mf
      );
      try {
        await accessToken.info('fakeToken');
        assert.fail('Expected ConfigurationError');
      } catch (e) {
        expect(errorMessage(e)).to.match(/required when DPoP is enabled/);
      }
      // Must fail before contacting userinfo, not silently fall back to Bearer.
      expect(mf.callCount, 'must not send a userinfo request when misconfigured').to.equal(0);
    });
  });

  describe('exchanging refresh token for token with TDF claims', () => {
    describe('using client credentials', () => {
      it('passes client creds with refresh grant type to token endpoint', async () => {
        const signingKey = await generateTestSigningKey();
        const mf = mockFetch({ access_token: 'fdfsdffsdf' });
        const accessToken = new AccessToken(
          {
            exchange: 'refresh',
            oidcOrigin: 'https://auth.invalid/auth/realms/yeet/',
            clientId: 'myid',
            refreshToken: 'refresh',
            signingKey,
            dpopEnabled: true,
          },
          DefaultCryptoService,
          mf
        );
        const res = await accessToken.get();
        expect(res).to.equal('fdfsdffsdf');
        expect(mf.lastCall.firstArg).to.match(
          /\/auth\/realms\/yeet\/protocol\/openid-connect\/token$/
        );
        const request = mf.lastCall.lastArg;
        const body = qsparse(request.body as string);
        expect(body).to.eql({
          grant_type: 'refresh_token',
          client_id: 'myid',
          refresh_token: 'refresh',
        });
        expect(request.headers).to.have.property('X-VirtruPubKey');
        expect(request.headers).to.have.property('DPoP');
      });
      it('passes client creds with refresh grant type to token endpoint and dPoP disabled', async () => {
        const signingKey = await generateTestSigningKey();
        const mf = mockFetch({ access_token: 'fdfsdffsdf' });
        const accessToken = new AccessToken(
          {
            exchange: 'refresh',
            oidcOrigin: 'https://auth.invalid/auth/realms/yeet/',
            clientId: 'myid',
            refreshToken: 'refresh',
            signingKey,
            dpopEnabled: false,
          },
          DefaultCryptoService,
          mf
        );
        const res = await accessToken.get();
        expect(res).to.equal('fdfsdffsdf');
        expect(mf.lastCall.firstArg).to.match(
          /\/auth\/realms\/yeet\/protocol\/openid-connect\/token$/
        );
        const request = mf.lastCall.lastArg;
        const body = qsparse(request.body as string);
        expect(body).to.eql({
          grant_type: 'refresh_token',
          client_id: 'myid',
          refresh_token: 'refresh',
        });
        expect(request.headers).not.to.have.property('X-VirtruPubKey');
        expect(request.headers).not.to.have.property('DPoP');
      });
    });
    describe('using browser flow', () => {
      it('passes only refresh token with refresh grant type to token endpoint', async () => {
        const signingKey = await generateTestSigningKey();
        const mf = mockFetch({ access_token: 'fake_token' });
        const accessToken = new AccessToken(
          {
            oidcOrigin: 'https://auth.invalid',
            exchange: 'refresh',
            clientId: 'browserclient',
            refreshToken: 'fakeRefreshToken',
            signingKey,
          },
          DefaultCryptoService,
          mf
        );
        const res = await accessToken.get();
        expect(res).to.eql('fake_token');
        expect(mf.lastCall.firstArg).to.match(/\/protocol\/openid-connect\/token$/);
        const body = qsparse(mf.lastCall.lastArg.body as string);
        expect(body).to.eql({
          grant_type: 'refresh_token',
          client_id: 'browserclient',
          refresh_token: 'fakeRefreshToken',
        });
      });
    });
  });

  describe('exchanging external JWT for token with TDF claims', () => {
    describe('using client credentials', () => {
      it('passes client creds and JWT with exchange grant type to token endpoint', async () => {
        const signingKey = await generateTestSigningKey();
        const mf = mockFetch({ access_token: 'fake_token' });
        const accessToken = new AccessToken(
          {
            oidcOrigin: 'https://auth.invalid//',
            clientId: 'myid',
            exchange: 'external',
            externalJwt: 'subject.token',
            signingKey,
          },
          DefaultCryptoService,
          mf
        );
        const res = await accessToken.get();
        expect(res).to.eql('fake_token');
        expect(mf.lastCall.firstArg).to.match(/\/protocol\/openid-connect\/token$/);
        const body = qsparse(mf.lastCall.lastArg.body as string);
        expect(body).to.eql({
          audience: 'myid',
          client_id: 'myid',
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: 'subject.token',
          subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
        });
      });
    });

    describe('using browser flow', () => {
      it('passes only external JWT with exchange grant type to token endpoint', async () => {
        const signingKey = await generateTestSigningKey();
        const mf = mockFetch({ access_token: 'fake_token' });
        const accessToken = new AccessToken(
          {
            exchange: 'external',
            oidcOrigin: 'https://auth.invalid',
            clientId: 'browserclient',
            externalJwt: 'fdfsdffsdf',
            signingKey,
          },
          DefaultCryptoService,
          mf
        );

        const res = await accessToken.get();
        expect(res).to.eql('fake_token');
        expect(mf.lastCall.firstArg).to.match(/\/protocol\/openid-connect\/token$/);
        const body = qsparse(mf.lastCall.lastArg.body as string);
        expect(body).to.eql({
          audience: 'browserclient',
          client_id: 'browserclient',
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: 'fdfsdffsdf',
          subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
        });
      });
    });
  });

  describe('get token', () => {
    describe('clientCredentials and no cached tokenset', () => {
      it('should call token endpoint using client credentials if no cached tokenset', async () => {
        const signingKey = await generateTestSigningKey();
        const mf = mockFetch({ access_token: 'notreal' });
        const accessTokenClient = new AccessToken(
          {
            oidcOrigin: 'https://auth.invalid/',
            clientId: 'myid',
            clientSecret: 'mysecret',
            exchange: 'client',
            signingKey,
          },
          DefaultCryptoService,
          mf
        );
        // Do a refresh to cache tokenset
        const atr = await accessTokenClient.get();
        expect(atr).to.eql('notreal');
        expect(mf.lastCall.firstArg).to.eql('https://auth.invalid/protocol/openid-connect/token');
        const parseArgs = qsparse(mf.lastCall.lastArg.body as string);
        expect(parseArgs).to.have.property('grant_type', 'client_credentials');
        expect(parseArgs).to.have.property('client_id', 'myid');
        expect(parseArgs).to.have.property('client_secret', 'mysecret');
      });

      it('should throw error if no cached tokenset and no client creds in config', async () => {
        const mf = mockFetch({ access_token: 'notreal' });
        try {
          const accessTokenClient = new AccessToken(
            {
              oidcOrigin: 'https://auth.invalid',
              exchange: 'client',
              clientId: '',
              clientSecret: undefined as unknown as string,
            },
            DefaultCryptoService,
            mf
          );

          await accessTokenClient.get();
        } catch (e) {
          expect(errorMessage(e)).to.match(/client identifier/);
        }
      });
    });
  });

  describe('cached tokenset', () => {
    it('should return a fresh cached token without any network call', async () => {
      const signingKey = await generateTestSigningKey();
      const mf = mockFetch({ access_token: 'notreal' });
      const accessTokenClient = new AccessToken(
        {
          oidcOrigin: 'https://auth.invalid',
          clientId: 'myid',
          clientSecret: 'mysecret',
          exchange: 'client',
          signingKey,
        },
        DefaultCryptoService,
        mf
      );
      const fresh = makeJwt(Date.now() / 1000 + 300);
      accessTokenClient.data = {
        refresh_token: 'r',
        access_token: fresh,
      };
      accessTokenClient.cachedExpiry = Date.now() / 1000 + 300;
      // Freshness is now decided locally; no userinfo round trip.
      const res = await accessTokenClient.get();
      expect(res).to.eql(fresh);
      expect(mf.callCount).to.eql(0);
    });
    it('should refresh the token when the cached token is expired', async () => {
      const signingKey = await generateTestSigningKey();
      const json = fake.resolves({ access_token: 'a' });
      const mf = fake((url: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        if (!init) {
          return Promise.reject(new Error('No init found'));
        }
        if (init.method === 'POST') {
          return Promise.resolve({ ...ok, json });
        }
        const requestUrl =
          typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
        return Promise.reject(new Error(`yee [${requestUrl}] [${JSON.stringify(init.headers)}]`));
      });
      const accessTokenClient = new AccessToken(
        {
          oidcOrigin: 'https://auth.invalid',
          clientId: 'myid',
          clientSecret: 'mysecret',
          exchange: 'client',
          signingKey,
        },
        DefaultCryptoService,
        mf
      );
      accessTokenClient.data = {
        refresh_token: 'r',
        access_token: 'old',
      };
      accessTokenClient.cachedExpiry = Date.now() / 1000 - 10; // already expired
      // Only the token endpoint (POST) is hit - the userinfo GET is gone.
      const res = await accessTokenClient.get();
      expect(res).to.eql('a');
      expect(mf.callCount).to.eql(1);
    });
    it('should dedupe concurrent refreshes into a single token exchange', async () => {
      const signingKey = await generateTestSigningKey();
      const json = fake.resolves({ access_token: 'a' });
      const mf = fake((url: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        if (!init) {
          return Promise.reject(new Error('No init found'));
        }
        if (init.method === 'POST') {
          return Promise.resolve({ ...ok, json });
        }
        const requestUrl =
          typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
        return Promise.reject(new Error(`yee [${requestUrl}] [${JSON.stringify(init.headers)}]`));
      });
      const accessTokenClient = new AccessToken(
        {
          oidcOrigin: 'https://auth.invalid',
          clientId: 'myid',
          clientSecret: 'mysecret',
          exchange: 'client',
          signingKey,
        },
        DefaultCryptoService,
        mf
      );
      // Fire several gets before any resolves; only one exchange should happen.
      const results = await Promise.all([
        accessTokenClient.get(),
        accessTokenClient.get(),
        accessTokenClient.get(),
      ]);
      expect(results).to.eql(['a', 'a', 'a']);
      expect(mf.callCount).to.eql(1);
    });
  });

  describe('withCreds', () => {
    for (const [name, create] of [
      [
        'client credentials',
        () =>
          new OIDCClientCredentialsProvider({
            clientId: 'id',
            clientSecret: 'secret',
            oidcOrigin: 'https://auth.invalid',
            dpopEnabled: true,
          }),
      ],
      [
        'refresh token',
        () =>
          new OIDCRefreshTokenProvider({
            clientId: 'id',
            refreshToken: 'refresh',
            oidcOrigin: 'https://auth.invalid',
            dpopEnabled: true,
          }),
      ],
      [
        'external JWT',
        () =>
          new OIDCExternalJwtProvider({
            clientId: 'id',
            externalJwt: 'jwt',
            oidcOrigin: 'https://auth.invalid',
            dpopEnabled: true,
          }),
      ],
    ] as const) {
      it(`${name} fails before network access without a key and succeeds after binding`, async () => {
        const provider = create();
        const mf = mockFetch({ access_token: 'test_token', refresh_token: 'refresh' });
        provider.oidcAuth.request = mf;
        const request = {
          url: 'https://kas.invalid/v2/rewrap',
          method: 'POST' as const,
          headers: {},
        };
        let error: unknown;
        try {
          await provider.withCreds(request);
        } catch (e) {
          error = e;
        }
        expect(error).to.be.instanceOf(ConfigurationError);
        expect(errorMessage(error)).to.match(/required when DPoP is enabled/);
        expect(mf.callCount).to.equal(0);

        await provider.updateClientPublicKey(await generateTestSigningKey());
        const result = await provider.withCreds(request);
        expect(result.headers).to.have.property('DPoP');
        expect(mf.callCount).to.be.greaterThan(0);
      });
    }

    it('uses the same key for both token request headers if the key changes during export', async () => {
      const first = await generateTestSigningKey();
      const second = await generateTestSigningKey();
      const mf = mockFetch({ access_token: 'test_token' });
      const service = { ...DefaultCryptoService };
      const token = new AccessToken(
        {
          exchange: 'client',
          clientId: 'id',
          clientSecret: 'secret',
          oidcOrigin: 'https://auth.invalid',
          dpopEnabled: true,
          signingKey: first,
        },
        service,
        mf
      );
      service.exportPublicKeyPem = async (key) => {
        const pem = await DefaultCryptoService.exportPublicKeyPem(key);
        await token.refreshTokenClaimsWithClientPubkeyIfNeeded(second);
        return pem;
      };
      await token.get();
      const headers = mf.lastCall.lastArg.headers as Record<string, string>;
      const { jwk } = JSON.parse(
        atob(headers.DPoP.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))
      ) as { jwk: JsonWebKey };
      expect(atob(headers['X-VirtruPubKey'])).to.equal(
        await DefaultCryptoService.exportPublicKeyPem(first.publicKey)
      );
      expect(jwk).to.deep.equal(await DefaultCryptoService.exportPublicKeyJwk(first.publicKey));
    });

    it('uses the key captured before awaiting token retrieval', async () => {
      const first = await generateTestSigningKey();
      const second = await generateTestSigningKey();
      const token = new AccessToken(
        {
          exchange: 'client',
          clientId: 'id',
          clientSecret: 'secret',
          oidcOrigin: 'https://auth.invalid',
          dpopEnabled: true,
          signingKey: first,
        },
        DefaultCryptoService
      );
      token.get = async () => {
        await token.refreshTokenClaimsWithClientPubkeyIfNeeded(second);
        return 'test_token';
      };
      const result = await token.withCreds({
        url: 'https://kas.invalid/v2/rewrap',
        method: 'POST',
        headers: {},
      });
      const { jwk } = JSON.parse(
        atob(String(result.headers.DPoP).split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))
      ) as { jwk: JsonWebKey };
      expect(jwk).to.deep.equal(await DefaultCryptoService.exportPublicKeyJwk(first.publicKey));
    });

    it('returns Bearer token without signingKey when DPoP is disabled', async () => {
      const mf = mockFetch({ access_token: 'test_token' });
      const accessToken = new AccessToken(
        {
          exchange: 'refresh',
          oidcOrigin: 'https://auth.invalid/auth/realms/test/',
          clientId: 'myid',
          refreshToken: 'refresh',
          dpopEnabled: false,
        },
        DefaultCryptoService,
        mf
      );
      const result = await accessToken.withCreds({
        url: 'https://kas.invalid/v2/rewrap',
        method: 'POST',
        headers: {},
      });
      expect(result.headers).to.have.property('Authorization', 'Bearer test_token');
      expect(result.headers).not.to.have.property('DPoP');
    });

    it('throws when DPoP is enabled but signingKey is missing', async () => {
      const mf = mockFetch({ access_token: 'test_token' });
      const accessToken = new AccessToken(
        {
          exchange: 'refresh',
          oidcOrigin: 'https://auth.invalid/auth/realms/test/',
          clientId: 'myid',
          refreshToken: 'refresh',
          dpopEnabled: true,
        },
        DefaultCryptoService,
        mf
      );
      try {
        await accessToken.withCreds({
          url: 'https://kas.invalid/v2/rewrap',
          method: 'POST',
          headers: {},
        });
        assert.fail('Expected ConfigurationError');
      } catch (e) {
        expect(errorMessage(e)).to.match(/required when DPoP is enabled/);
      }
    });

    it('token exchange (doPost via get) throws when DPoP is enabled but signingKey is missing', async () => {
      const mf = mockFetch({ access_token: 'test_token' });
      const accessToken = new AccessToken(
        {
          exchange: 'refresh',
          oidcOrigin: 'https://auth.invalid/auth/realms/test/',
          clientId: 'myid',
          refreshToken: 'refresh',
          dpopEnabled: true,
        },
        DefaultCryptoService,
        mf
      );
      try {
        await accessToken.get();
        assert.fail('Expected ConfigurationError');
      } catch (e) {
        expect(errorMessage(e)).to.match(/required when DPoP is enabled/);
      }
      // Same consistent failure as info()/withCreds — never POST to the token endpoint.
      expect(mf.callCount, 'must not POST to the token endpoint when misconfigured').to.equal(0);
    });

    it('deferred key binding: withCreds succeeds after refreshTokenClaimsWithClientPubkeyIfNeeded', async () => {
      // The legitimate deferred-binding flow (mirrors opentdf.ts `ready`):
      // construct DPoP-enabled with NO key, bind the key later, then request.
      const mf = mockFetch({ access_token: 'test_token' });
      const accessToken = new AccessToken(
        {
          exchange: 'refresh',
          oidcOrigin: 'https://auth.invalid/auth/realms/test/',
          clientId: 'myid',
          refreshToken: 'refresh',
          dpopEnabled: true,
        },
        DefaultCryptoService,
        mf
      );
      const signingKey = await generateTestSigningKey();
      await accessToken.refreshTokenClaimsWithClientPubkeyIfNeeded(signingKey);
      const result = await accessToken.withCreds({
        url: 'https://kas.invalid/v2/rewrap',
        method: 'POST',
        headers: {},
      });
      expect(result.headers).to.have.property('Authorization', 'DPoP test_token');
      expect(result.headers).to.have.property('DPoP');
    });

    it('strips query and fragment from the DPoP proof htu (RFC 9449 §4.2)', async () => {
      const signingKey = await generateTestSigningKey();
      const mf = mockFetch({ access_token: 'test_token' });
      const accessToken = new AccessToken(
        {
          exchange: 'refresh',
          oidcOrigin: 'https://auth.invalid/auth/realms/test/',
          clientId: 'myid',
          refreshToken: 'refresh',
          signingKey,
          dpopEnabled: true,
        },
        DefaultCryptoService,
        mf
      );
      const result = await accessToken.withCreds({
        url: 'https://platform.invalid/key-access-servers?pagination.offset=0',
        method: 'GET',
        headers: {},
      });

      const decodeJwtPayload = (jwt: string): Record<string, unknown> => {
        let b64 = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
        while (b64.length % 4 !== 0) {
          b64 += '=';
        }
        return JSON.parse(atob(b64)) as Record<string, unknown>;
      };
      const payload = decodeJwtPayload(result.headers.DPoP);
      expect(payload.htu).to.equal('https://platform.invalid/key-access-servers');
      expect(payload.htm).to.equal('GET');
    });
  });
});
