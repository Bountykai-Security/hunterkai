const express = require("express");
const path = require("path");
const { DataTypes, Sequelize } = require("sequelize");

const sequelize = new Sequelize(process.env.DATABASE_URL);
const Invoice = sequelize.define("Invoice", { storageKey: DataTypes.UUID, customerId: DataTypes.INTEGER });
const INVOICE_DIR = "/srv/billing/invoices";
const app = express();

app.get("/invoices/:id/download", async (req, res) => {
  const invoice = await Invoice.findByPk(req.params.id);
  if (!invoice) {
    return res.sendStatus(404);
  }
  res.download(path.join(INVOICE_DIR, `${invoice.storageKey}.pdf`));
});

app.listen(3000);
