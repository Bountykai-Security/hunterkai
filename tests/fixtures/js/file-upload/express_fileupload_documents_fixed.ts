import { randomUUID } from "crypto";
import path from "path";
import express from "express";
import fileUpload, { UploadedFile } from "express-fileupload";

const PUBLIC_DIR = path.join(__dirname, "public");
const app = express();
app.use(fileUpload());
app.use(express.static(PUBLIC_DIR));

app.post("/documents", async (req, res) => {
  const document = req.files?.document as UploadedFile;
  const name = randomUUID() + (document.mimetype === "application/pdf" ? ".pdf" : ".bin");
  await document.mv(path.join(PUBLIC_DIR, "documents", name));
  res.status(201).json({ url: `/documents/${name}` });
});

export default app;
