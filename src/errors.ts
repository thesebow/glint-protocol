export const GLINT_ERROR_CODES = {
  MALFORMED_JSON: 'MALFORMED_JSON',
  MALFORMED_ENVELOPE: 'MALFORMED_ENVELOPE',
  FORBIDDEN_KEY: 'FORBIDDEN_KEY',
  DEPTH_LIMIT_EXCEEDED: 'DEPTH_LIMIT_EXCEEDED',
  NODE_LIMIT_EXCEEDED: 'NODE_LIMIT_EXCEEDED',
  PAYLOAD_TOO_LARGE: 'PAYLOAD_TOO_LARGE',
  UNSUPPORTED_VERSION: 'UNSUPPORTED_VERSION',
  UNSUPPORTED_ALGORITHM: 'UNSUPPORTED_ALGORITHM',
  ALG_MISMATCH: 'ALG_MISMATCH',
  KEY_NOT_FOUND: 'KEY_NOT_FOUND',
  KEY_EXPIRED: 'KEY_EXPIRED',
  INVALID_KEY: 'INVALID_KEY',
  INVALID_SIGNATURE: 'INVALID_SIGNATURE',
  EXPIRED: 'EXPIRED',
  CLOCK_SKEW: 'CLOCK_SKEW',
  REPLAY_DETECTED: 'REPLAY_DETECTED',
  ISSUER_MISMATCH: 'ISSUER_MISMATCH',
  TYPE_MISMATCH: 'TYPE_MISMATCH',
  STREAM_ID_MISMATCH: 'STREAM_ID_MISMATCH',
  SEQUENCE_GAP: 'SEQUENCE_GAP',
  CHAIN_BROKEN: 'CHAIN_BROKEN',
  STREAM_ALREADY_CLOSED: 'STREAM_ALREADY_CLOSED',
  STREAM_TRUNCATED: 'STREAM_TRUNCATED',
  INVALID_CURSOR: 'INVALID_CURSOR',
  HTTP_BINDING_MISMATCH: 'HTTP_BINDING_MISMATCH',
} as const;

export type GlintErrorCode = (typeof GLINT_ERROR_CODES)[keyof typeof GLINT_ERROR_CODES];

export class GlintError extends Error {
  public readonly code: GlintErrorCode;
  public readonly details: Readonly<Record<string, string | number | boolean>> | undefined;

  public constructor(
    code: GlintErrorCode,
    message: string,
    details?: Readonly<Record<string, string | number | boolean>>,
  ) {
    super(message);
    this.name = 'GlintError';
    this.code = code;
    this.details = details;
    Object.setPrototypeOf(this, new.target.prototype);
  }

  public toJSON(): {
    name: string;
    code: GlintErrorCode;
    message: string;
    details?: Readonly<Record<string, string | number | boolean>>;
  } {
    if (this.details !== undefined) {
      return {
        name: this.name,
        code: this.code,
        message: this.message,
        details: this.details,
      };
    }
    return {
      name: this.name,
      code: this.code,
      message: this.message,
    };
  }
}

export function isGlintError(value: unknown): value is GlintError {
  return value instanceof GlintError;
}
