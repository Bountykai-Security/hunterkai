// The console for visitors of an observatory: a guide answers what they type.
const guide = new Map(Object.entries({
  tee: "Write into both logs",
  uname: "This is the old refractor",
  pwd: "You stand under the great dome",
}));

const answer = (line) => guide.get(line.trim()) ?? "Please ask an astronomer";

const openStarAtlas = (driver) =>
  driver.connect({ host: process.env.ATLAS_HOST, user: "astronomer", pwd: process.env.ATLAS_PASSWORD });

module.exports = { answer, openStarAtlas };
