function backupPlan(database) {
  return { tool: "pg_dump", flags: "--no-owner", target: database };
}

module.exports = { backupPlan };
