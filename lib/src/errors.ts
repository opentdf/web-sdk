function scrubCause(error?: Error, d?: number): { cause?: Error } {
  if (!error || (d && d > 4)) {
    return {};
  }
  if (!error.name) {
    return {};
  }
  const cause = new Error(error.name, scrubCause(error.cause as Error, (d || 0) + 1));
  if (error.message) {
    cause.message = error.message;
  }
  if (error.stack) {
    cause.stack = error.stack;
  }
  return { cause };
}

export function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

/**
 * Root class for all errors thrown by this library.
 * This should not be thrown directly, but rather one of its subclasses.
 */
export class TdfError extends Error {
  override name = 'TdfError';

  constructor(message?: string, cause?: Error) {
    super(message, scrubCause(cause));
    // Error is funny (only on ES5? So  guess just IE11 we have to worry about?)
    // https://github.com/Microsoft/TypeScript-wiki/blob/main/Breaking-Changes.md#extending-built-ins-like-error-array-and-map-may-no-longer-work
    // https://stackoverflow.com/questions/41102060/typescript-extending-error-class#comment70895020_41102306
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Errors that indicate the client or method does not have valid options.
 */
export class ConfigurationError extends TdfError {
  override name = 'ConfigurationError';
}

/**
 * The assigned data attribute is not in the correct form.
 */
export class AttributeValidationError extends ConfigurationError {
  override name = 'AttributeValidationError';
  attribute: unknown;
  constructor(message: string, attribute: unknown, cause?: Error) {
    super(message, cause);
    this.attribute = attribute;
  }
}

/**
 * The range given to decrypt selected portions of ciphertext is malformed
 * (offset or length not a non-negative safe integer) or cannot be satisfied
 * (offset past the end of the decrypted data). An offset equal to the size of
 * the decrypted data is valid and returns nothing. The end is the size recorded
 * in the manifest, checked before the file is authenticated, so a tampered file
 * can also cause this.
 */
export class DecryptRangeError extends ConfigurationError {
  override name = 'DecryptRangeError';
}

/**
 * Errors that indicate the TDF object is corrupt, invalid, or fails validation or decrypt.
 */
export class InvalidFileError extends TdfError {
  override name = 'InvalidFileError';
  /**
   * Raw KAS bad-request reason when constructed from a 400 / InvalidArgument rewrap response,
   * kept separate from the formatted message (which includes the KAS URL).
   */
  readonly rewrapReason?: string;

  constructor(message?: string, cause?: Error, rewrapReason?: string) {
    super(message, cause);
    if (rewrapReason !== undefined) {
      this.rewrapReason = rewrapReason;
    }
  }
}

/**
 * Constructs an {@link InvalidFileError} for a 400 / InvalidArgument KAS rewrap response,
 * preserving the raw server `reason` separately from the formatted URL message.
 */
export function createRewrapBadRequestError(url: string, reason: string): InvalidFileError {
  return new InvalidFileError(
    `400 for [${url}]: rewrap bad request [${reason}]`,
    undefined,
    reason
  );
}

/**
 * Indicates a decrypt failure, either due to an incorrect key, corrupt ciphertext, or inappropriate key parameters.
 */
export class DecryptError extends InvalidFileError {
  override name = 'DecryptError';
}

export class IntegrityError extends InvalidFileError {
  override name = 'IntegrityError';
}

/**
 * A write used up the AES-GCM invocation budget for a single data encryption
 * key. Payload segments use random 96-bit IVs, so the chance of an IV
 * collision grows with the square of the segment count; NIST SP 800-38D §8.3
 * therefore allows at most 2^32 invocations per key, and the writer stops
 * before the segment that would exceed it. Not a
 * `ConfigurationError`: the options were valid, and many segments were
 * encrypted before the budget ran out. The partial output is unusable and must
 * be discarded; retry with a larger segment size or split the input.
 */
export class IvExhaustionError extends TdfError {
  override name = 'IvExhaustionError';
}

/**
 * Thrown when a KAS URL found in one or more required key access objects are not in the list of known and allowed KASes in the client.
 * This may indicate a malicious file - e.g. an attempt to DDoS a server by listing it as the KAS for many files, or to siphon credentials using a lookalike URL.
 */
export class UnsafeUrlError extends InvalidFileError {
  override name = 'UnsafeUrlError';
  readonly url: string[];

  constructor(message: string, ...url: string[]) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
    this.url = url;
  }
}

/**
 * A network error (no response) from rewrap or other endpoint, Possibly fixed by retrying or adjusting your network settings; could indicate network failure.
 */
export class NetworkError extends TdfError {
  override name = 'NetworkError';
}

/**
 * The service reports an unexpected error on its behalf, or a subcomponent (5xx).
 */
export class ServiceError extends TdfError {
  override name = 'ServiceError';
}

/** Authentication failure (401) */
export class UnauthenticatedError extends TdfError {
  override name = 'UnauthenticatedError';
}

/** Authorization failure (403) */
export class PermissionDeniedError extends TdfError {
  override name = 'PermissionDeniedError';
  readonly requiredObligations?: string[];
  /**
   * The error the key access server returned with the denial, as it sent it. For a rewrap, it
   * ends with the KAS's cause category, such as `forbidden` or `forbidden: pdp-denied`.
   */
  readonly reason?: string;

  constructor(message: string, obligations?: string[], cause?: Error, reason?: string) {
    super(message, cause);
    if (obligations && obligations.length > 0) {
      this.requiredObligations = obligations;
    }
    if (reason) {
      this.reason = reason;
    }
  }
}

/**
 * Version of file is unsupported, or file uses a feature that is not supported by this version of the library.
 */
export class UnsupportedFeatureError extends TdfError {
  override name = 'UnsupportedFeatureError';
}

/**
 * One or more attribute value FQNs were not found on the platform.
 * Thrown by {@link validateAttributes} and {@link validateAttributeValue} when the platform
 * does not recognize the requested FQNs.
 */
export class AttributeNotFoundError extends TdfError {
  override name = 'AttributeNotFoundError';
}
