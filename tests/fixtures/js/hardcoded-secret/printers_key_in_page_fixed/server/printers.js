// The server knows the key of the printers, and gives it to nobody.
const { PRINTERS_API_KEY } = process.env;

export async function sendToPrinters(card) {
  const answer = await fetch("https://printers.example.org/v1/jobs", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${PRINTERS_API_KEY}`,
    },
    body: JSON.stringify({ greeting: card.greeting, copies: card.copies }),
  });
  if (!answer.ok) throw new Error("the printers did not take the card");
}
