import { isSame } from "./digests.js";
import { Member } from "./models.js";

export async function signIn(name, entered) {
  const member = await Member.findOne({ where: { name } });
  if (!member || !isSame(entered, member.entry)) {
    return null;
  }
  return member;
}
