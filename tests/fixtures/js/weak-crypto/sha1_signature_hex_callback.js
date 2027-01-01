export async function stampOrder(order) {
  const body = new TextEncoder().encode(JSON.stringify(order.items));
  const digest = await crypto.subtle.digest("SHA-1", body);
  let signature = "";
  new Uint8Array(digest).forEach((byte) => {
    signature += byte.toString(16).padStart(2, "0");
  });
  return { ...order, signature };
}
