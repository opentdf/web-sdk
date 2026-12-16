import { create } from '@bufbuild/protobuf';
import { assert } from 'chai';
import sinon from 'sinon';
import type { HttpRequest } from '../../tdf3/src/client/index.js';
import { Client } from '../../tdf3/src/client/index.js';
import { EncryptParamsBuilder } from '../../tdf3/src/client/builders.js';
import { base64 } from '../../src/encodings/index.js';
import { ConfigurationError } from '../../src/errors.js';
import {
  Algorithm,
  AttributeRuleTypeEnum,
  ValueSchema,
} from '../../src/platform/policy/objects_pb.js';
import { getMocks } from '../mocks/index.js';

const Mocks = getMocks();
const platformUrl = 'https://platform.example';
const defaultKas = 'https://configured.example/kas';
const baseKas = 'https://base.example/kas';
const mappedKas = 'https://mapped.example/kas';
const attributeFqn = 'https://example.com/attr/classification';
const mappedFqn = `${attributeFqn}/value/mapped`;
const unmappedFqn = `${attributeFqn}/value/unmapped`;

const authProvider = {
  updateClientPublicKey: async () => {},
  withCreds: (httpReq: HttpRequest) =>
    Promise.resolve({
      ...httpReq,
      headers: { ...httpReq.headers, Authorization: 'Bearer dummy-auth-token' },
    }),
};

const mappedKey = (kasUri: string, kid: string, pem: string) => ({
  kasId: `id-${kid}`,
  kasUri,
  publicKey: { algorithm: Algorithm.EC_P256, kid, pem },
});

const baseConfiguration = {
  configuration: {
    base_key: {
      kas_uri: baseKas,
      public_key: { algorithm: 'rsa:2048', kid: 'base-kid', pem: Mocks.kasPublicKey },
    },
  },
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function urlFor(input: string | URL | Request): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
}

async function expectBaseKeyError(action: Promise<unknown>): Promise<void> {
  try {
    await action;
  } catch (error) {
    assert.instanceOf(error, ConfigurationError);
    assert.match(error.message, /Base\s*Key/i);
    return;
  }
  assert.fail('expected ConfigurationError identifying the Base Key');
}

describe('autoconfigure key splits', () => {
  let client: Client;
  let fetchStub: sinon.SinonStub;

  beforeEach(() => {
    client = new Client({
      kasEndpoint: defaultKas,
      platformUrl,
      dpopKeys: Mocks.entityKeyPair(),
      clientId: 'id',
      authProvider,
    });
    fetchStub = sinon.stub(globalThis, 'fetch');
  });

  afterEach(() => sinon.restore());

  for (const sameKid of [false, true]) {
    it(`uses mapped key material for both ALL_OF recipients${sameKid ? ' with the same KID' : ''}`, async () => {
      const otherKas = 'https://other.example/kas';
      const firstKid = 'first-kid';
      const secondKid = sameKid ? firstKid : 'second-kid';
      fetchStub.callsFake((input: string | URL | Request) => {
        const url = urlFor(input);
        if (url.includes('GetKeyMappingsByFqns')) {
          return Promise.resolve(
            jsonResponse({
              fqnKeyMappings: {
                [mappedFqn]: {
                  rule: AttributeRuleTypeEnum.ALL_OF,
                  keys: [mappedKey(mappedKas, firstKid, Mocks.entityECPublicKey)],
                },
                [unmappedFqn]: {
                  rule: AttributeRuleTypeEnum.ALL_OF,
                  keys: [mappedKey(otherKas, secondKid, Mocks.extraECPublicKey)],
                },
              },
            })
          );
        }
        throw new Error(`unexpected fetch: ${url}`);
      });

      const stream = await client.encrypt(
        new EncryptParamsBuilder()
          .withStringSource('message')
          .withAttributes([mappedFqn, unmappedFqn])
          .withAutoconfigure()
          .build()
      );
      const keyAccess = stream.manifest.encryptionInformation.keyAccess;
      assert.sameDeepMembers(
        keyAccess.map(({ url, kid }) => ({ url, kid })),
        [
          { url: mappedKas, kid: firstKid },
          { url: otherKas, kid: secondKid },
        ]
      );
      assert.notEqual(keyAccess[0].sid, keyAccess[1].sid, 'ALL_OF requires separate splits');
      assert.equal(fetchStub.callCount, 1, 'complete mappings need no other network calls');
    });
  }

  it('ignores value, attribute, and namespace grants and uses only the WellKnown Base Key', async () => {
    const grant = { id: 'grant-id', uri: 'https://grant.example/kas' };
    const value = create(ValueSchema, {
      fqn: unmappedFqn,
      grants: [grant],
      attribute: {
        fqn: attributeFqn,
        rule: AttributeRuleTypeEnum.ALL_OF,
        grants: [grant],
        namespace: { fqn: 'https://example.com', grants: [grant] },
      },
    });
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse(baseConfiguration));
      throw new Error(`unexpected fetch: ${url}`);
    });

    const stream = await client.encrypt({
      ...new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build(),
      scope: { attributeValues: [value] },
    });
    assert.deepEqual(
      stream.manifest.encryptionInformation.keyAccess.map(({ url, kid }) => ({ url, kid })),
      [{ url: baseKas, kid: 'base-kid' }]
    );
    assert.equal(fetchStub.callCount, 1);
  });

  for (const missing of ['empty', 'omitted'] as const) {
    it(`retains an ${missing} mapping alongside mapped recipients`, async () => {
      fetchStub.callsFake((input: string | URL | Request) => {
        const url = urlFor(input);
        if (url.includes('GetKeyMappingsByFqns')) {
          return Promise.resolve(
            jsonResponse({
              fqnKeyMappings: {
                [mappedFqn]: {
                  rule: AttributeRuleTypeEnum.ALL_OF,
                  keys: [mappedKey(mappedKas, 'mapped-kid', Mocks.entityECPublicKey)],
                },
                ...(missing === 'empty'
                  ? { [unmappedFqn]: { rule: AttributeRuleTypeEnum.ALL_OF, keys: [] } }
                  : {}),
              },
            })
          );
        }
        if (url.includes('GetWellKnownConfiguration'))
          return Promise.resolve(jsonResponse(baseConfiguration));
        throw new Error(`unexpected fetch: ${url}`);
      });

      const stream = await client.encrypt(
        new EncryptParamsBuilder()
          .withStringSource('message')
          .withAttributes([mappedFqn, unmappedFqn])
          .withAutoconfigure()
          .build()
      );
      const keyAccess = stream.manifest.encryptionInformation.keyAccess;
      assert.sameDeepMembers(
        keyAccess.map(({ url, kid }) => ({ url, kid })),
        [
          { url: mappedKas, kid: 'mapped-kid' },
          { url: baseKas, kid: 'base-kid' },
        ]
      );
      assert.notEqual(keyAccess[0].sid, keyAccess[1].sid, 'both ALL_OF values must participate');
      const policy = JSON.parse(base64.decode(stream.manifest.encryptionInformation.policy)) as {
        body: { dataAttributes: Array<{ attribute: string }> };
      };
      assert.sameMembers(
        policy.body.dataAttributes.map(({ attribute }) => attribute),
        [mappedFqn, unmappedFqn]
      );
      assert.equal(fetchStub.callCount, 2, 'no deprecated RPC or key endpoint is used');
    });
  }

  it('includes hydrated unmapped values in both the policy and recipients with partial explicit scope', async () => {
    const mappedValue = create(ValueSchema, {
      fqn: mappedFqn,
      attribute: { fqn: attributeFqn, rule: AttributeRuleTypeEnum.ALL_OF },
      kasKeys: [mappedKey(mappedKas, 'mapped-kid', Mocks.entityECPublicKey)],
    });
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetKeyMappingsByFqns')) {
        return Promise.resolve(
          jsonResponse({
            fqnKeyMappings: { [unmappedFqn]: { rule: AttributeRuleTypeEnum.ALL_OF, keys: [] } },
          })
        );
      }
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse(baseConfiguration));
      throw new Error(`unexpected fetch: ${url}`);
    });

    const stream = await client.encrypt({
      ...new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build(),
      scope: { attributes: [mappedFqn, unmappedFqn], attributeValues: [mappedValue] },
    });
    const keyAccess = stream.manifest.encryptionInformation.keyAccess;
    assert.sameDeepMembers(
      keyAccess.map(({ url, kid }) => ({ url, kid })),
      [
        { url: mappedKas, kid: 'mapped-kid' },
        { url: baseKas, kid: 'base-kid' },
      ]
    );
    assert.notEqual(keyAccess[0].sid, keyAccess[1].sid);
    const policy = JSON.parse(base64.decode(stream.manifest.encryptionInformation.policy)) as {
      body: { dataAttributes: Array<{ attribute: string }> };
    };
    assert.sameMembers(
      policy.body.dataAttributes.map(({ attribute }) => attribute),
      [mappedFqn, unmappedFqn]
    );
    assert.equal(fetchStub.callCount, 2);
  });

  it('shares an ANY_OF split when the first requested FQN is omitted from mappings', async () => {
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetKeyMappingsByFqns')) {
        return Promise.resolve(
          jsonResponse({
            fqnKeyMappings: {
              [mappedFqn]: {
                rule: AttributeRuleTypeEnum.ANY_OF,
                keys: [mappedKey(mappedKas, 'mapped-kid', Mocks.entityECPublicKey)],
              },
            },
          })
        );
      }
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse(baseConfiguration));
      throw new Error(`unexpected fetch: ${url}`);
    });

    const stream = await client.encrypt(
      new EncryptParamsBuilder()
        .withStringSource('message')
        .withAttributes([unmappedFqn, mappedFqn])
        .withAutoconfigure()
        .build()
    );
    const keyAccess = stream.manifest.encryptionInformation.keyAccess;
    assert.sameDeepMembers(
      keyAccess.map(({ url, kid }) => ({ url, kid })),
      [
        { url: baseKas, kid: 'base-kid' },
        { url: mappedKas, kid: 'mapped-kid' },
      ]
    );
    assert.isString(keyAccess[0].sid);
    assert.isNotEmpty(keyAccess[0].sid);
    assert.equal(keyAccess[0].sid, keyAccess[1].sid);
    assert.equal(fetchStub.callCount, 2);
  });

  it('requires a Base Key when autoconfigure receives an empty explicit split plan', async () => {
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse({ configuration: {} }));
      if (url.includes('PublicKey') || url.includes('kas_public_key')) {
        return Promise.resolve(
          jsonResponse({
            publicKey: Mocks.kasPublicKey,
            kid: 'legacy-kid',
            algorithm: 'rsa:2048',
            url: defaultKas,
          })
        );
      }
      throw new Error(`unexpected fetch: ${url}`);
    });
    await expectBaseKeyError(
      client.encrypt({
        ...new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build(),
        splitPlan: [],
      })
    );
    assert.equal(fetchStub.callCount, 1, 'must not fall back to legacy key endpoints');
  });

  it('uses the WellKnown Base Key when autoconfiguring an empty policy', async () => {
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse(baseConfiguration));
      throw new Error(`unexpected fetch: ${url}`);
    });
    const stream = await client.encrypt(
      new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build()
    );
    assert.deepEqual(
      stream.manifest.encryptionInformation.keyAccess.map(({ url, kid }) => ({ url, kid })),
      [{ url: baseKas, kid: 'base-kid' }]
    );
    const policy = JSON.parse(base64.decode(stream.manifest.encryptionInformation.policy)) as {
      body: { dataAttributes: Array<{ attribute: string }> };
    };
    assert.isEmpty(policy.body.dataAttributes);
    assert.equal(fetchStub.callCount, 1);
  });

  for (const kid of ['   ', 42]) {
    it(`rejects a Base Key with malformed KID ${JSON.stringify(kid)}`, async () => {
      fetchStub.callsFake((input: string | URL | Request) => {
        const url = urlFor(input);
        if (url.includes('GetWellKnownConfiguration'))
          return Promise.resolve(
            jsonResponse({
              configuration: {
                base_key: {
                  ...baseConfiguration.configuration.base_key,
                  public_key: { ...baseConfiguration.configuration.base_key.public_key, kid },
                },
              },
            })
          );
        throw new Error(`unexpected fetch: ${url}`);
      });
      await expectBaseKeyError(
        client.encrypt(
          new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build()
        )
      );
      assert.equal(fetchStub.callCount, 1);
    });
  }

  it('rejects incomplete selected mapping material without any key lookup', async () => {
    const value = create(ValueSchema, {
      fqn: mappedFqn,
      attribute: { fqn: attributeFqn, rule: AttributeRuleTypeEnum.ALL_OF },
      kasKeys: [
        { kasUri: mappedKas, publicKey: { algorithm: Algorithm.EC_P256, kid: 'mapped-kid' } },
      ],
    });
    fetchStub.callsFake((input: string | URL | Request) => {
      throw new Error(`unexpected fetch: ${urlFor(input)}`);
    });
    try {
      await client.encrypt({
        ...new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build(),
        scope: { attributeValues: [value] },
      });
      assert.fail('expected an incomplete mapping error');
    } catch (error) {
      assert.instanceOf(error, ConfigurationError);
      assert.match(error.message, /incomplete.*mapping/i);
    }
    assert.equal(fetchStub.callCount, 0);
  });

  it('uses supplied matching key material for an explicit split without an algorithm or lookup', async () => {
    const value = create(ValueSchema, {
      fqn: mappedFqn,
      attribute: { fqn: attributeFqn, rule: AttributeRuleTypeEnum.ALL_OF },
      kasKeys: [mappedKey(mappedKas, 'mapped-kid', Mocks.entityECPublicKey)],
    });
    fetchStub.callsFake((input: string | URL | Request) => {
      throw new Error(`unexpected fetch: ${urlFor(input)}`);
    });
    const stream = await client.encrypt({
      ...new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build(),
      scope: { attributeValues: [value] },
      splitPlan: [{ kas: mappedKas, kid: 'mapped-kid', sid: '1' }],
    });
    assert.deepEqual(
      stream.manifest.encryptionInformation.keyAccess.map(({ url, kid }) => ({ url, kid })),
      [{ url: mappedKas, kid: 'mapped-kid' }]
    );
    assert.equal(fetchStub.callCount, 0);
  });

  it('rejects mixed mapped and unmapped values when the Base Key is unavailable', async () => {
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetKeyMappingsByFqns'))
        return Promise.resolve(
          jsonResponse({
            fqnKeyMappings: {
              [mappedFqn]: {
                rule: AttributeRuleTypeEnum.ALL_OF,
                keys: [mappedKey(mappedKas, 'mapped-kid', Mocks.entityECPublicKey)],
              },
              [unmappedFqn]: { rule: AttributeRuleTypeEnum.ALL_OF, keys: [] },
            },
          })
        );
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse({ configuration: {} }));
      throw new Error(`unexpected fetch: ${url}`);
    });
    await expectBaseKeyError(
      client.encrypt(
        new EncryptParamsBuilder()
          .withStringSource('message')
          .withAttributes([mappedFqn, unmappedFqn])
          .withAutoconfigure()
          .build()
      )
    );
    assert.equal(fetchStub.callCount, 2);
  });

  it('rejects grant-only values without a usable Base Key', async () => {
    const value = create(ValueSchema, {
      fqn: unmappedFqn,
      grants: [{ id: 'grant-id', uri: 'https://grant.example/kas' }],
      attribute: { fqn: attributeFqn, rule: AttributeRuleTypeEnum.ALL_OF },
    });
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetWellKnownConfiguration'))
        return Promise.resolve(jsonResponse({ configuration: {} }));
      throw new Error(`unexpected fetch: ${url}`);
    });
    await expectBaseKeyError(
      client.encrypt({
        ...new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build(),
        scope: { attributeValues: [value] },
      })
    );
    assert.equal(fetchStub.callCount, 1);
  });

  for (const [description, baseKey] of [
    ['a missing Base Key', undefined],
    [
      'a Base Key missing its KID',
      {
        ...baseConfiguration.configuration.base_key,
        public_key: { ...baseConfiguration.configuration.base_key.public_key, kid: '' },
      },
    ],
    [
      'a Base Key with invalid PEM',
      {
        ...baseConfiguration.configuration.base_key,
        public_key: { ...baseConfiguration.configuration.base_key.public_key, pem: 'not a key' },
      },
    ],
    [
      'a Base Key with an invalid KAS URI',
      { ...baseConfiguration.configuration.base_key, kas_uri: 'not a url' },
    ],
  ] as const) {
    it(`rejects ${description} without trying legacy key endpoints`, async () => {
      fetchStub.callsFake((input: string | URL | Request) => {
        const url = urlFor(input);
        if (url.includes('GetWellKnownConfiguration')) {
          return Promise.resolve(jsonResponse({ configuration: { base_key: baseKey } }));
        }
        throw new Error(`unexpected fetch: ${url}`);
      });
      await expectBaseKeyError(
        client.encrypt(
          new EncryptParamsBuilder().withStringSource('message').withAutoconfigure().build()
        )
      );
      assert.equal(fetchStub.callCount, 1);
    });
  }

  it('does not fall back to the deprecated attribute RPC when key mappings are unimplemented', async () => {
    fetchStub.callsFake((input: string | URL | Request) => {
      const url = urlFor(input);
      if (url.includes('GetKeyMappingsByFqns')) {
        return Promise.resolve(
          jsonResponse({ code: 'unimplemented', message: 'not implemented' }, 501)
        );
      }
      throw new Error(`unexpected fetch: ${url}`);
    });
    try {
      await client.encrypt(
        new EncryptParamsBuilder()
          .withStringSource('message')
          .withAttributes([mappedFqn])
          .withAutoconfigure()
          .build()
      );
      assert.fail('expected the mapping RPC failure');
    } catch (error) {
      assert.match((error as Error).message, /GetKeyMappingsByFqns/);
    }
    assert.equal(fetchStub.callCount, 1);
  });
});
