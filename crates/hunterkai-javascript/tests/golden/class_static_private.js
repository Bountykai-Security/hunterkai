// Static blocks, private methods, static getters and computed member names.
const KEY = "dyn";
class Config {
  static #instance;
  static {
    Config.#instance = load();
  }
  #parse(text) { return JSON.parse(text); }
  static get instance() { return Config.#instance; }
  [KEY]() { return 1; }
  ["literal"]() { return 2; }
}
