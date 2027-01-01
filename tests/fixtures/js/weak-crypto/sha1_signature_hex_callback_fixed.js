export async function stampOrder(order, signingKey) {
  const body = new TextEncoder().encode(JSON.stringify(order.items));
  const mac = await crypto.subtle.sign("HMAC", signingKey, body);
  let signature = "";
  new Uint8Array(mac).forEach((byte) => {
    signature += byte.toString(16).padStart(2, "0");
  });
  return { ...order, signature };
}
