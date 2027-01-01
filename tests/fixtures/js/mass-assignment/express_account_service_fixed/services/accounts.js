const mongoose = require("mongoose");

const Account = mongoose.model("Account", new mongoose.Schema({ name: String, email: String, role: String }));

async function applyProfileChanges(accountId, changes) {
  return Account.findByIdAndUpdate(accountId, { name: String(changes.name), email: String(changes.email) }, { new: true });
}

module.exports = { applyProfileChanges };
