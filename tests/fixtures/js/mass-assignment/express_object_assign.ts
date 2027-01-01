import express from "express";

interface Account {
  id: string;
  displayName: string;
  plan: "free" | "pro";
  isAdmin: boolean;
}

const accounts = new Map<string, Account>();
const app = express();
app.use(express.json());

app.patch("/accounts/:id", (req, res) => {
  const account = accounts.get(req.params.id);
  if (!account) {
    return res.status(404).end();
  }
  Object.assign(account, req.body);
  res.json(account);
});

export default app;
