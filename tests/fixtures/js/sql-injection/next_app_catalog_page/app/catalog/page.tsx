import Link from "next/link";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

type CatalogProps = {
  searchParams: Promise<{ category?: string; page?: string }>;
};

export default async function CatalogPage({ searchParams }: CatalogProps) {
  const { category = "all", page = "1" } = await searchParams;
  const offset = (Number(page) - 1) * 24;
  const sql = `SELECT id, title FROM products WHERE category = '${category}' ORDER BY title LIMIT 24 OFFSET ${offset}`;
  const { rows } = await pool.query(sql);
  return (
    <ul>
      {rows.map((product) => (
        <li key={product.id}>
          <Link href={`/products/${product.id}`}>{product.title}</Link>
        </li>
      ))}
    </ul>
  );
}
