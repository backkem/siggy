/**
 * Binding-level decode errors.
 *
 * @module
 */

/** A binding frame or header that could not be decoded (maps to `bad_request`). */
export class BindingError extends Error {
  constructor(message: string) {
    super(`binding: ${message}`);
    this.name = "BindingError";
  }
}
