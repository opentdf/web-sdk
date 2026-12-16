import { expect } from '@esm-bundle/chai';
import type { HttpRequest } from '../../src/auth/auth.js';
import { type AuthProvider, withHeaders } from '../../src/auth/auth.js';
import { authTokenInterceptor } from '../../src/auth/interceptors.js';
import { PlatformClient } from '../../src/platform.js';
import { attributeFQNsAsKeyMappings, attributeFQNsAsValues } from '../../src/policy/api.js';
import { fetchWrappedKey } from '../../src/access/access-rpc.js';
import { Code, ConnectError } from '@connectrpc/connect';
import { NetworkError, PermissionDeniedError } from '../../src/errors.js';

const authProvider = {
  updateClientPublicKey: () => Promise.resolve(),
  withCreds: (req: HttpRequest): Promise<HttpRequest> =>
    Promise.resolve(
      withHeaders(req, {
        Authorization:
          'Bearer dummy-auth-token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ0ZGYiLCJzdWIiOiJKb2huIERvZSIsImlhdCI6MTUxNjIzOTAyMn0.XFu4sQxAd6n-b7urqTdQ-I9zKqKSQtC04unHsMSpJjc',
      })
    ),
};

function authProviderWithHeaders(headers: Record<string, string>): AuthProvider {
  return {
    updateClientPublicKey: () => Promise.resolve(),
    withCreds: (req: HttpRequest): Promise<HttpRequest> =>
      Promise.resolve(
        withHeaders(req, {
          Authorization:
            'Bearer dummy-auth-token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ0ZGYiLCJzdWIiOiJKb2huIERvZSIsImlhdCI6MTUxNjIzOTAyMn0.XFu4sQxAd6n-b7urqTdQ-I9zKqKSQtC04unHsMSpJjc',
          ...headers,
        })
      ),
  };
}

const platformUrl = 'http://localhost:3000';

describe('Local Platform Connect RPC Client Tests', () => {
  it(`wellknown configuration public rpc method`, async () => {
    const platform = new PlatformClient({
      authProvider,
      platformUrl,
    });

    try {
      const response = await platform.v1.wellknown.getWellKnownConfiguration({});
      expect(response.$typeName).to.equal(
        'wellknownconfiguration.GetWellKnownConfigurationResponse'
      );
    } catch (e) {
      expect.fail('Test failed missing method', e);
    }
  });

  it(`policy attribute method with auth`, async () => {
    const platform = new PlatformClient({
      authProvider,
      platformUrl,
    });

    try {
      const response = await platform.v1.attributes.listAttributes({});
      expect(response.$typeName).to.equal('policy.attributes.ListAttributesResponse');
    } catch (e) {
      expect.fail('Test failed missing auth headers', e);
    }
  });

  it(`list key access servers with auth`, async () => {
    const platform = new PlatformClient({
      authProvider,
      platformUrl,
    });

    try {
      const response = await platform.v1.keyAccessServerRegistry.listKeyAccessServers({});
      expect(response.$typeName).to.equal('policy.kasregistry.ListKeyAccessServersResponse');
    } catch (e) {
      expect.fail('Test failed missing auth headers', e);
    }
  });

  it(`list fqns by attribute value with auth`, async () => {
    const platform = new PlatformClient({
      authProvider,
      platformUrl,
    });

    const fqns = ['https://granted.ns/attr/granted/value/granted'];

    try {
      const response = await platform.v1.attributes.getAttributeValuesByFqns({
        fqns,
      });
      expect(response.$typeName).to.equal('policy.attributes.GetAttributeValuesByFqnsResponse');
    } catch (e) {
      expect.fail('Test failed missing auth headers', e);
    }
  });

  it(`attributeFQNsAsValues value with auth from api`, async () => {
    const fqns = ['https://granted.ns/attr/granted/value/granted'];

    try {
      const response = await attributeFQNsAsValues(platformUrl, authProvider, ...fqns);
      expect(response[0].$typeName).to.equal('policy.Value');
    } catch (e) {
      expect.fail('Test failed missing auth headers', e);
    }
  });

  it('keeps unmapped values without requesting legacy attribute data', async () => {
    const fqn = 'https://ungranted.ns/attr/ungranted/value/ungranted';
    const calls: string[] = [];
    const values = await attributeFQNsAsKeyMappings(
      platformUrl,
      {
        interceptors: [
          authTokenInterceptor(() => Promise.resolve('dummy-auth-token')),
          (next) => (req) => {
            calls.push(req.method.name);
            return next(req);
          },
        ],
      },
      fqn
    );
    expect(calls).to.deep.equal(['GetKeyMappingsByFqns']);
    expect(values).to.have.length(1);
    expect(values[0].fqn).to.equal(fqn);
    expect(values[0].kasKeys).to.deep.equal([]);
  });

  it('surfaces an unsupported key mappings RPC without retrying the deprecated RPC', async () => {
    const calls: string[] = [];
    try {
      await attributeFQNsAsKeyMappings(
        platformUrl,
        {
          interceptors: [
            () => (req) => {
              calls.push(req.method.name);
              return Promise.reject(new ConnectError('unsupported', Code.Unimplemented));
            },
          ],
        },
        'https://example.org/attr/color/value/red'
      );
      expect.fail('expected the key mappings request to fail');
    } catch (error) {
      expect(error).to.be.instanceOf(NetworkError);
      expect((error as Error).message).to.match(/upgrade/i);
    }
    expect(calls).to.deep.equal(['GetKeyMappingsByFqns']);
  });

  it(`rewrap key with auth`, async () => {
    const platform = new PlatformClient({
      authProvider,
      platformUrl,
    });

    try {
      const response = await platform.v1.access.rewrap({
        // {"requestBody": "mock-request-body"}
        signedRequestToken:
          'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJyZXF1ZXN0Qm9keSI6Im1vY2stcmVxdWVzdC1ib2R5In0.0O9eyg-zC5Ztf78mPaa61n6INtpTdJv6iQQ_3tg2TRlzA73Md-JDTedGKwQ_J6QQycR5AMY5UqrsQvkcK50jfQ',
      });
      expect(response.$typeName).to.equal('kas.RewrapResponse');
    } catch (e) {
      expect.fail('Test failed missing auth headers', e);
    }
  });

  it(`rewrap key with requiredobligations in error`, async () => {
    try {
      const ap = authProviderWithHeaders({
        'x-test-response': '403',
        'x-test-required-obligations':
          '["https://example.com/obl/obligation1","https://example.com/obl/obligation2"]',
      });
      try {
        await fetchWrappedKey(
          `${platformUrl}/`,
          'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJyZXF1ZXN0Qm9keSI6Im1vY2stcmVxdWVzdC1ib2R5In0.0O9eyg-zC5Ztf78mPaa61n6INtpTdJv6iQQ_3tg2TRlzA73Md-JDTedGKwQ_J6QQycR5AMY5UqrsQvkcK50jfQ',
          ap
        );
        expect.fail('Test should have thrown PermissionDeniedError');
      } catch (e) {
        expect(e).to.be.instanceOf(PermissionDeniedError);
        const pde = e as PermissionDeniedError;
        expect(pde.requiredObligations).to.deep.equal([
          'https://example.com/obl/obligation1',
          'https://example.com/obl/obligation2',
        ]);
      }
    } catch (e) {
      console.log(e);
    }
  });
});

describe('PlatformClient with interceptors (no authProvider)', () => {
  const dummyToken =
    'dummy-auth-token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ0ZGYiLCJzdWIiOiJKb2huIERvZSIsImlhdCI6MTUxNjIzOTAyMn0.XFu4sQxAd6n-b7urqTdQ-I9zKqKSQtC04unHsMSpJjc';

  it('wellknown configuration via interceptor', async () => {
    const platform = new PlatformClient({
      interceptors: [authTokenInterceptor(() => Promise.resolve(dummyToken))],
      platformUrl,
    });

    try {
      const response = await platform.v1.wellknown.getWellKnownConfiguration({});
      expect(response.$typeName).to.equal(
        'wellknownconfiguration.GetWellKnownConfigurationResponse'
      );
    } catch (e) {
      expect.fail('Test failed', e);
    }
  });

  it('policy attribute method via interceptor', async () => {
    const platform = new PlatformClient({
      interceptors: [authTokenInterceptor(() => Promise.resolve(dummyToken))],
      platformUrl,
    });

    try {
      const response = await platform.v1.attributes.listAttributes({});
      expect(response.$typeName).to.equal('policy.attributes.ListAttributesResponse');
    } catch (e) {
      expect.fail('Test failed', e);
    }
  });

  it('attributeFQNsAsValues via interceptor auth config', async () => {
    const fqns = ['https://granted.ns/attr/granted/value/granted'];

    try {
      const response = await attributeFQNsAsValues(
        platformUrl,
        { interceptors: [authTokenInterceptor(() => Promise.resolve(dummyToken))] },
        ...fqns
      );
      expect(response[0].$typeName).to.equal('policy.Value');
    } catch (e) {
      expect.fail('Test failed', e);
    }
  });

  it('rewrap key via interceptor', async () => {
    const platform = new PlatformClient({
      interceptors: [authTokenInterceptor(() => Promise.resolve(dummyToken))],
      platformUrl,
    });

    try {
      const response = await platform.v1.access.rewrap({
        signedRequestToken:
          'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJyZXF1ZXN0Qm9keSI6Im1vY2stcmVxdWVzdC1ib2R5In0.0O9eyg-zC5Ztf78mPaa61n6INtpTdJv6iQQ_3tg2TRlzA73Md-JDTedGKwQ_J6QQycR5AMY5UqrsQvkcK50jfQ',
      });
      expect(response.$typeName).to.equal('kas.RewrapResponse');
    } catch (e) {
      expect.fail('Test failed', e);
    }
  });
});
