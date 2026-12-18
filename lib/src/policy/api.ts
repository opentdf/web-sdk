import { NetworkError } from '../errors.js';
import { type AuthConfig, resolveInterceptors } from '../auth/interceptors.js';
import { extractRpcErrorMessage, getPlatformUrlFromKasEndpoint } from '../utils.js';
import { PlatformClient } from '../platform.js';
import type { Value } from './attributes.js';
import type {
  GetAttributeValuesByFqnsResponse,
  GetKeyMappingsByFqnsResponse,
} from '../platform/policy/attributes/attributes_pb.js';
import { create } from '@bufbuild/protobuf';
import { Code, ConnectError } from '@connectrpc/connect';
import { AttributeSchema, ValueSchema } from '../platform/policy/objects_pb.js';

// Derives the attribute-level FQN from an attribute value FQN by dropping the
// `/value/<value>` segment (e.g. https://ns/attr/name/value/v -> https://ns/attr/name).
function attributeFqnFromValueFqn(valueFqn: string): string {
  return valueFqn.split('/value/')[0];
}

/**
 * Resolves attribute value FQNs to {@link Value}s carrying their effective mapped KAS
 * keys via the GetKeyMappingsByFqns RPC. Values without mapped keys are retained
 * so the client can substitute a Base Key before planning splits.
 */
export async function attributeFQNsAsKeyMappings(
  platformUrl: string,
  auth: AuthConfig,
  ...fqns: string[]
): Promise<Value[]> {
  platformUrl = getPlatformUrlFromKasEndpoint(platformUrl);
  const platform = new PlatformClient({ interceptors: resolveInterceptors(auth), platformUrl });

  let response: GetKeyMappingsByFqnsResponse;
  try {
    response = await platform.v1.attributes.getKeyMappingsByFqns({ fqns });
  } catch (e) {
    if (e instanceof ConnectError && e.code === Code.Unimplemented) {
      throw new NetworkError(
        `[${platformUrl}] [GetKeyMappingsByFqns] ${extractRpcErrorMessage(e)}. ` +
          'Upgrade the platform or supply complete mapped attribute values, including attribute rules and KAS keys.'
      );
    }
    throw new NetworkError(`[${platformUrl}] [GetKeyMappingsByFqns] ${extractRpcErrorMessage(e)}`);
  }

  const values: Value[] = [];
  // The server normalizes response keys to lower case. An omitted value can still
  // use the rule returned for another value of the same attribute.
  const rulesByAttribute = new Map<string, NonNullable<Value['attribute']>['rule']>();
  for (const fqn of fqns) {
    const mapping = response.fqnKeyMappings[fqn.toLowerCase()];
    if (mapping) {
      rulesByAttribute.set(attributeFqnFromValueFqn(fqn).toLowerCase(), mapping.rule);
    }
  }

  for (const fqn of fqns) {
    const mapping = response.fqnKeyMappings[fqn.toLowerCase()];
    const attributeFqn = attributeFqnFromValueFqn(fqn);
    values.push(
      create(ValueSchema, {
        fqn,
        kasKeys: mapping?.keys ?? [],
        attribute: create(AttributeSchema, {
          fqn: attributeFqn,
          rule: mapping?.rule ?? rulesByAttribute.get(attributeFqn.toLowerCase()),
        }),
      })
    );
  }

  return values;
}

// TODO KAS: go over web-sdk and remove policyEndpoint that is only defined to be used here
export async function attributeFQNsAsValues(
  platformUrl: string,
  auth: AuthConfig,
  ...fqns: string[]
): Promise<Value[]> {
  platformUrl = getPlatformUrlFromKasEndpoint(platformUrl);
  const platform = new PlatformClient({ interceptors: resolveInterceptors(auth), platformUrl });
  return fetchAttributeFQNsAsValues(platform, platformUrl, fqns);
}

// Resolves attribute value FQNs via GetAttributeValuesByFqns.
async function fetchAttributeFQNsAsValues(
  platform: PlatformClient,
  platformUrl: string,
  fqns: string[]
): Promise<Value[]> {
  let response: GetAttributeValuesByFqnsResponse;
  try {
    response = await platform.v1.attributes.getAttributeValuesByFqns({
      fqns,
    });
  } catch (e) {
    throw new NetworkError(
      `[${platformUrl}] [GetAttributeValuesByFqns] ${extractRpcErrorMessage(e)}`
    );
  }

  const values: Value[] = [];
  for (const [fqn, av] of Object.entries(response.fqnAttributeValues)) {
    let value = av.value;
    if (!value) {
      if (!av.attribute) {
        console.warn(`Missing attribute definition for [${fqn}]; is this a valid attribute?`);
        continue;
      }
      console.warn(`Missing value definition for [${fqn}]; using attribute definition only.`);

      value = create(ValueSchema, { attribute: av.attribute, fqn });
    } else if (av.attribute && !value?.attribute) {
      value.attribute = av.attribute;
    }

    values.push(value);
  }
  return values;
}
