// Comments inside a callee expression do not reach the recorded call texts.
db.collection("users") // every user
  /* only matching names */ .find({ name: input })
  .limit(10);
const value = api /* the client */ .get(url);
