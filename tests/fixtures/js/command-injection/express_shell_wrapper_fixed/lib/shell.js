const { execSync } = require("child_process");

function run(command) {
  return execSync(command, { encoding: "utf8", timeout: 30000 });
}

module.exports = { run };
