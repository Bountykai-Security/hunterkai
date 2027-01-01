// The console for visitors of an observatory: a guide answers what they type.
const guide = new Map(Object.entries({
  tee: "copy-to-both-logs",
  uname: "name-the-telescope",
  pwd: "under-which-dome",
}));

const answer = (line) => guide.get(line.trim()) ?? "ask-an-astronomer";

const openStarAtlas = (driver) =>
  driver.connect({ host: process.env.ATLAS_HOST, user: "astronomer", pwd: "meteor-0123456789" });

module.exports = { answer, openStarAtlas };
