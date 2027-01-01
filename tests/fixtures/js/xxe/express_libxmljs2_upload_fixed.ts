import express from "express";
import multer from "multer";
import { parseXmlString } from "libxmljs2";

const upload = multer({ storage: multer.memoryStorage() });
const app = express();

app.post("/catalog/upload", upload.single("catalog"), (req, res) => {
  const xml = req.file?.buffer.toString("utf8") ?? "";
  const doc = parseXmlString(xml, { noent: false, dtdload: false, nonet: true });
  res.json({ products: doc.find("//product").length });
});

export default app;
