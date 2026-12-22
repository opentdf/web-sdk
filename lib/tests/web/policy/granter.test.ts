import { expect } from '@esm-bundle/chai';
import { create } from '@bufbuild/protobuf';
import { plan } from '../../../src/policy/granter.js';
import { AttributeRuleType } from '../../../src/policy/attributes.js';
import * as matr from './mock-attrs.js';
import {
  Algorithm,
  AttributeSchema,
  KeyAccessServerSchema,
  NamespaceSchema,
  SimpleKasKeySchema,
  SimpleKasPublicKeySchema,
  ValueSchema,
} from '../../../src/platform/policy/objects_pb.js';
import { kasECCert, kasPublicKey } from '../../mocks/pems.js';

const expectedStep = (kasUri: string, sid: string, kid: 'e1' | 'r1' = 'r1') => ({
  kas: {
    $typeName: 'policy.SimpleKasPublicKey',
    kasUri,
    algorithm: kid === 'e1' ? Algorithm.EC_P256 : Algorithm.RSA_2048,
    kid,
    pem: kid === 'e1' ? kasECCert : kasPublicKey,
  },
  sid,
  kid,
});

const makeSimpleKasKey = (kasUri: string, kid: string) =>
  create(SimpleKasKeySchema, {
    kasUri,
    kasId: kasUri,
    publicKey: create(SimpleKasPublicKeySchema, {
      algorithm: Algorithm.RSA_2048,
      kid,
      pem: kasPublicKey,
    }),
  });

const buildValue = ({
  valueKasKeys = [],
  attributeKasKeys = [],
  namespaceKasKeys = [],
  valueGrants = [],
  attributeGrants = [],
  namespaceGrants = [],
  namespaceFqn = 'https://kaskeys.ns',
  attributeName = 'test',
  valueName = 'test',
  rule = AttributeRuleType.UNSPECIFIED,
}: {
  valueKasKeys?: ReturnType<typeof makeSimpleKasKey>[];
  attributeKasKeys?: ReturnType<typeof makeSimpleKasKey>[];
  namespaceKasKeys?: ReturnType<typeof makeSimpleKasKey>[];
  valueGrants?: ReturnType<typeof create<typeof KeyAccessServerSchema>>[];
  attributeGrants?: ReturnType<typeof create<typeof KeyAccessServerSchema>>[];
  namespaceGrants?: ReturnType<typeof create<typeof KeyAccessServerSchema>>[];
  namespaceFqn?: string;
  attributeName?: string;
  valueName?: string;
  rule?: AttributeRuleType;
}) => {
  const namespace = create(NamespaceSchema, {
    fqn: namespaceFqn,
    name: 'kaskeys',
    active: true,
    id: '',
    grants: namespaceGrants,
    kasKeys: namespaceKasKeys,
  });
  const attribute = create(AttributeSchema, {
    fqn: `${namespace.fqn}/attr/${attributeName}`,
    name: attributeName,
    namespace,
    active: true,
    id: '',
    rule,
    values: [],
    grants: attributeGrants,
    kasKeys: attributeKasKeys,
  });
  return create(ValueSchema, {
    fqn: `${attribute.fqn}/value/${valueName}`,
    value: valueName,
    attribute,
    active: true,
    id: '',
    kasKeys: valueKasKeys,
    resourceMappings: [],
    subjectMappings: [],
    grants: valueGrants,
    obligations: [],
  });
};

describe('policy/granter', () => {
  describe('constructs kao template', () => {
    for (const { name, attrs, e } of [
      { name: 'one actual', attrs: [matr.valRelAus], e: [{ kas: matr.kasAu, sid: '1' }] },
      {
        name: 'one actual with default',
        attrs: [matr.valClassA, matr.valRelAus],
        e: [{ kas: matr.kasAu, sid: '1' }],
      },
      { name: 'one defaulted attr default', attrs: [matr.valClassA], e: [] },
      { name: 'empty policy', attrs: [], e: [] },
      {
        name: 'shares',
        attrs: [matr.valRelAus, matr.valRelCan, matr.valRelUsa],
        e: [matr.kasAu, matr.kasCa, matr.kasUs].map((kas) => ({ kas, sid: '1' })),
      },
      {
        name: 'splits',
        attrs: [matr.valN2KHCS, matr.valN2KSI],
        e: [
          { kas: matr.kasUsHCS, sid: '1' },
          { kas: matr.kasUsSA, sid: '2' },
        ],
      },
      {
        name: 'simplifies two with a default',
        attrs: [matr.valClassS, matr.valRelGbr, matr.valN2KINT],
        e: [{ kas: matr.kasUk, sid: '1' }],
      },
      {
        name: 'compartments',
        attrs: [matr.valClassS, matr.valRelGbr, matr.valRelUsa, matr.valN2KHCS, matr.valN2KSI],
        e: [
          { kas: matr.kasUsHCS, sid: '1' },
          { kas: matr.kasUk, sid: '2' },
          { kas: matr.kasUs, sid: '2' },
          { kas: matr.kasUsSA, sid: '3' },
        ],
      },
    ]) {
      const expected = e.map(({ kas, sid }) => expectedStep(kas, sid));
      it(name, () => {
        const p = plan(matr.valuesFor(attrs));
        expect(p).to.deep.equal(expected);
      });
    }
  });

  describe('mapped key overloading', () => {
    for (const { attrs, expectedPlan } of [
      {
        attrs: [{ fqn: `${matr.nsUngranted}/attr/ungranted/value/ungranted` }],
        expectedPlan: [],
      },
      {
        attrs: [{ fqn: `${matr.nsUngranted}/attr/ungranted/value/granted` }],
        expectedPlan: [
          expectedStep(matr.evenMoreSpecificKas, '1', 'e1'),
          expectedStep(matr.evenMoreSpecificKas, '1', 'r1'),
        ],
      },
      {
        attrs: [{ fqn: `${matr.nsUngranted}/attr/granted/value/ungranted` }],
        expectedPlan: [
          expectedStep(matr.specifiedKas, '1', 'e1'),
          expectedStep(matr.specifiedKas, '1', 'r1'),
        ],
      },
      {
        attrs: [{ fqn: `${matr.nsUngranted}/attr/granted/value/granted` }],
        expectedPlan: [
          expectedStep(matr.evenMoreSpecificKas, '1', 'e1'),
          expectedStep(matr.evenMoreSpecificKas, '1', 'r1'),
        ],
      },
      {
        attrs: [{ fqn: `${matr.nsGranted}/attr/ungranted/value/ungranted` }],
        expectedPlan: [
          expectedStep(matr.lessSpecificKas, '1', 'e1'),
          expectedStep(matr.lessSpecificKas, '1', 'r1'),
        ],
      },
      {
        attrs: [{ fqn: `${matr.nsGranted}/attr/ungranted/value/granted` }],
        expectedPlan: [
          expectedStep(matr.evenMoreSpecificKas, '1', 'e1'),
          expectedStep(matr.evenMoreSpecificKas, '1', 'r1'),
        ],
      },
      {
        attrs: [{ fqn: `${matr.nsGranted}/attr/granted/value/ungranted` }],
        expectedPlan: [
          expectedStep(matr.specifiedKas, '1', 'e1'),
          expectedStep(matr.specifiedKas, '1', 'r1'),
        ],
      },
      {
        attrs: [{ fqn: `${matr.nsGranted}/attr/granted/value/granted` }],
        expectedPlan: [
          expectedStep(matr.evenMoreSpecificKas, '1', 'e1'),
          expectedStep(matr.evenMoreSpecificKas, '1', 'r1'),
        ],
      },
      {
        attrs: [
          { fqn: `${matr.nsUngranted}/attr/ungranted/value/ungranted` },
          { fqn: `${matr.nsUngranted}/attr/ungranted/value/granted` },
        ],
        expectedPlan: [
          expectedStep(matr.evenMoreSpecificKas, '1', 'e1'),
          expectedStep(matr.evenMoreSpecificKas, '1', 'r1'),
        ],
      },
    ]) {
      const name = attrs.map((attr) => attr.fqn).join('+');
      it(name, () => {
        const platformAttrs = attrs.map((attr) => matr.valueFor(attr.fqn));
        const p = plan(platformAttrs);
        expect(p).to.deep.equal(expectedPlan);
      });
    }
  });

  describe('kasKeys precedence', () => {
    it('uses value kasKeys over attribute and namespace', () => {
      const valueKey = makeSimpleKasKey('https://kas.value/', 'v1');
      const attributeKey = makeSimpleKasKey('https://kas.attribute/', 'a1');
      const namespaceKey = makeSimpleKasKey('https://kas.namespace/', 'n1');
      const value = buildValue({
        valueKasKeys: [valueKey],
        attributeKasKeys: [attributeKey],
        namespaceKasKeys: [namespaceKey],
      });
      const kas = Object.assign({ kasUri: valueKey.kasUri }, valueKey.publicKey);
      expect(plan([value])).to.deep.equal([{ kas, sid: '1', kid: 'v1' }]);
    });

    it('uses attribute kasKeys when value has none', () => {
      const attributeKey = makeSimpleKasKey('https://kas.attribute/', 'a1');
      const namespaceKey = makeSimpleKasKey('https://kas.namespace/', 'n1');
      const value = buildValue({
        attributeKasKeys: [attributeKey],
        namespaceKasKeys: [namespaceKey],
      });
      const kas = Object.assign({ kasUri: attributeKey.kasUri }, attributeKey.publicKey);
      expect(plan([value])).to.deep.equal([{ kas, sid: '1', kid: 'a1' }]);
    });

    it('uses namespace kasKeys when value and attribute have none', () => {
      const namespaceKey = makeSimpleKasKey('https://kas.namespace/', 'n1');
      const value = buildValue({
        namespaceKasKeys: [namespaceKey],
      });
      const kas = Object.assign({ kasUri: namespaceKey.kasUri }, namespaceKey.publicKey);
      expect(plan([value])).to.deep.equal([{ kas, sid: '1', kid: 'n1' }]);
    });

    const legacyGrant = create(KeyAccessServerSchema, { uri: 'https://legacy.kas/' });
    const grantCases: { name: string; grants: Parameters<typeof buildValue>[0] }[] = [
      { name: 'value', grants: { valueGrants: [legacyGrant] } },
      { name: 'attribute', grants: { attributeGrants: [legacyGrant] } },
      { name: 'namespace', grants: { namespaceGrants: [legacyGrant] } },
      {
        name: 'all levels',
        grants: {
          valueGrants: [legacyGrant],
          attributeGrants: [legacyGrant],
          namespaceGrants: [legacyGrant],
        },
      },
    ];
    for (const { name, grants } of grantCases) {
      it(`ignores legacy grants at ${name} when there are no kasKeys`, () => {
        expect(plan([buildValue(grants)])).to.deep.equal([]);
      });
    }

    it('uses namespace kasKeys despite more specific legacy grants', () => {
      const namespaceKey = makeSimpleKasKey('https://kas.namespace/', 'n1');
      const value = buildValue({
        valueGrants: [legacyGrant],
        attributeGrants: [legacyGrant],
        namespaceKasKeys: [namespaceKey],
      });
      const kas = Object.assign({ kasUri: namespaceKey.kasUri }, namespaceKey.publicKey);
      expect(plan([value])).to.deep.equal([{ kas, sid: '1', kid: 'n1' }]);
    });

    it('does not use grants or less specific keys when a selected mapping has no public key', () => {
      const value = buildValue({
        valueKasKeys: [create(SimpleKasKeySchema, { kasUri: 'https://kas.value/' })],
        attributeKasKeys: [makeSimpleKasKey('https://kas.attribute/', 'a1')],
        valueGrants: [legacyGrant],
        attributeGrants: [legacyGrant],
        namespaceGrants: [legacyGrant],
      });
      expect(plan([value])).to.deep.equal([]);
    });

    it('handles multiple values with per-value kasKeys', () => {
      const valueKeyA = makeSimpleKasKey('https://kas.a/', 'a1');
      const valueKeyB = makeSimpleKasKey('https://kas.b/', 'b1');
      const valueA = buildValue({
        valueKasKeys: [valueKeyA],
        attributeName: 'multi',
        valueName: 'a',
      });
      const valueB = buildValue({
        valueKasKeys: [valueKeyB],
        attributeName: 'multi',
        valueName: 'b',
      });
      const kasA = Object.assign({ kasUri: valueKeyA.kasUri }, valueKeyA.publicKey);
      const kasB = Object.assign({ kasUri: valueKeyB.kasUri }, valueKeyB.publicKey);
      expect(plan([valueA, valueB])).to.deep.equal([
        { kas: kasA, sid: '1', kid: 'a1' },
        { kas: kasB, sid: '2', kid: 'b1' },
      ]);
    });

    it('plans hierarchy values as separate splits', () => {
      const first = makeSimpleKasKey('https://kas.a/', 'a1');
      const second = makeSimpleKasKey('https://kas.b/', 'b1');
      const values = [first, second].map((key, index) =>
        buildValue({
          valueKasKeys: [key],
          attributeName: 'hierarchy',
          valueName: `level-${index}`,
          rule: AttributeRuleType.HIERARCHY,
        })
      );
      expect(plan(values)).to.deep.equal([
        { kas: Object.assign({ kasUri: first.kasUri }, first.publicKey), sid: '1', kid: 'a1' },
        { kas: Object.assign({ kasUri: second.kasUri }, second.publicKey), sid: '2', kid: 'b1' },
      ]);
    });
  });
});
