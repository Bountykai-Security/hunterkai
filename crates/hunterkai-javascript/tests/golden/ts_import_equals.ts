// TypeScript import-equals forms and `export =`.
import fs = require("fs");
import Alias = Validation.Rules;
export import Re = Validation;
const text = fs.readFileSync("a");
export = { text, Alias };
