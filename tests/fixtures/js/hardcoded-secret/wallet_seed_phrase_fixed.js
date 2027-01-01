const { Wallet } = require("ethers");

const recoveryWords = process.env.TREASURY_RECOVERY_WORDS;

function treasuryWallet(provider) {
  return Wallet.fromPhrase(recoveryWords, provider);
}

module.exports = { treasuryWallet };
