// A file mixing require and import, and exports of both kinds.
import config from "./config";
const db = require("./db");
export const query = (sql) => db.run(sql, config);
module.exports.legacy = query;
