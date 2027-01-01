import { digestOf } from "./digests.js";
import { Member } from "./models.js";

export async function signIn(name, entered) {
  const member = await Member.findOne({ where: { name } });
  if (!member || member.entry !== digestOf(entered)) {
    return null;
  }
  return member;
}
