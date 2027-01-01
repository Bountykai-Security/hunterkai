// Every form of require with a constant module name is an import.
const fs = require("fs");
const { exec, spawn: run } = require("node:child_process");
const join = require("path").join;
const { promisify } = require("util"), lodash = require(`lodash`);
const { a: { deep }, rest = 1, ...others } = require("./config");
let late;
late = require("./late");
require("dotenv").config();
const inline = require("debug")("app");
function lazy() {
  const crypto = require("crypto");
  return crypto.randomBytes(8);
}
