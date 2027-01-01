// The page sends a greeting card to the printers itself.
const { VITE_PRINTERS_URL, VITE_PRINTERS_API_KEY } = import.meta.env;

export async function printCard(card) {
  const answer = await fetch(`${VITE_PRINTERS_URL}/jobs`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${VITE_PRINTERS_API_KEY}`,
    },
    body: JSON.stringify({ greeting: card.greeting, copies: card.copies }),
  });
  if (!answer.ok) throw new Error("the printers did not take the card");
  return answer.json();
}
