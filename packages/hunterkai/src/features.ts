/**
 * The parts of the interactive app that a version can ship without, and whether this one has them.
 *
 * Both send code of the repository to a model the user chose. This constant is the only switch:
 * there is no flag, environment variable or setting for it. A feature that is off is not listed in
 * menus, help or setup, and asking for it anyway says so and names what works. With both off, the
 * app never opens a model session and never looks for a model server.
 *
 * @module
 */

/** Which optional features the interactive app has. */
export interface AppFeatures {
  /** `/fix <id>`: a model proposes a change, which the app applies after the user approved it. */
  readonly fix: boolean;
  /** Free text in the input box goes to a model: the user's own API key, or a local model. */
  readonly ownKeyChat: boolean;
}

/** The features of this version. */
export const APP_FEATURES: AppFeatures = { fix: false, ownKeyChat: false };

/** True when the app itself can call a model, so a key, a local model and a spending cap have a use. */
export function usesOwnModel(features: AppFeatures): boolean {
  return features.fix || features.ownKeyChat;
}
