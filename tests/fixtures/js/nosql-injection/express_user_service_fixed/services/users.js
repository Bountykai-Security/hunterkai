const { MongoClient } = require("mongodb");

const users = new MongoClient(process.env.MONGO_URL).db("app").collection("users");

async function findByCredentials(username, apiKey) {
  return users.findOne({ username: String(username), apiKey: String(apiKey) });
}

module.exports = { findByCredentials };
