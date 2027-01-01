// The page hands a greeting card to its own server.
export async function printCard(card) {
  const answer = await fetch(import.meta.env.VITE_CARDS_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ greeting: card.greeting, copies: card.copies }),
  });
  if (!answer.ok) throw new Error("the printers did not take the card");
  return answer.json();
}
