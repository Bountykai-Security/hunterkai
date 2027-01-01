import { notFound } from "next/navigation";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export default async function AuthorPage({ params }: { params: Promise<{ handle: string }> }) {
  const { handle } = await params;
  const { rows } = await pool.query("SELECT name, about FROM authors WHERE handle = $1", [handle]);
  const [author] = rows;
  if (!author) notFound();
  return (
    <article>
      <h1>{author.name}</h1>
      <p>{author.about}</p>
    </article>
  );
}
