import { readPicture } from "./digests.js";
import { Member } from "./models.js";

export async function pictureOf(name) {
  const member = await Member.findOne({ where: { name } });
  if (!member) {
    return null;
  }
  return readPicture(member.name);
}
