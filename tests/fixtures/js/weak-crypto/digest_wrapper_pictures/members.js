import { isCurrent } from "./digests.js";
import { Member } from "./models.js";

export async function pictureOf(name) {
  const member = await Member.findOne({ where: { name } });
  if (!member || !isCurrent(member.picture)) {
    return null;
  }
  return member.picture;
}
