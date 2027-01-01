import { MongoClient } from "mongodb";

const client = new MongoClient(process.env.MONGO_URL);

export default async function handler(req, res) {
  const owner = req.query.owner;
  const notes = await client.db("app").collection("notes").find({ $where: `this.owner == '${owner}'` }).toArray();
  res.status(200).json(notes);
}
