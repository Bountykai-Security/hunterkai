import express, { Request, Response } from "express";
import { Pool } from "pg";

class InvoiceRepository {
  constructor(private readonly pool: Pool) {}

  async byCustomer(customerId: string) {
    const result = await this.pool.query("SELECT id, amount FROM invoices WHERE customer_id = $1", [customerId]);
    return result.rows;
  }
}

class InvoiceController {
  constructor(private readonly invoices: InvoiceRepository) {}

  async list(req: Request, res: Response) {
    const rows = await this.invoices.byCustomer(String(req.params.customerId));
    res.json(rows);
  }
}

const controller = new InvoiceController(new InvoiceRepository(new Pool()));
const app = express();
app.get("/customers/:customerId/invoices", (req, res) => controller.list(req, res));

export default app;
