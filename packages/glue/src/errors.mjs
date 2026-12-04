// Sanitized error model for the glue layer. Messages are fixed strings and never
// include caller input, raw SQL, file paths or child-process output.

export class GlueError extends Error {
  /**
   * @param {string} code stable machine-readable code (UPPER_SNAKE_CASE)
   * @param {string} message fixed human-readable message
   */
  constructor(code, message) {
    super(message);
    this.name = 'GlueError';
    this.code = code;
  }
}

export function fail(code, message) {
  throw new GlueError(code, message);
}
