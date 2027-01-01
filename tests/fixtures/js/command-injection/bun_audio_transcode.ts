import express from "express";

const app = express();
app.use(express.json());

function transcodeCommand(encoder: string, mono: boolean): string[] {
  let command = [encoder, "--quiet"];
  if (mono) {
    command = [...command, "--downmix"];
  }
  return command.concat(["-o", "/srv/audio/latest.ogg", "/srv/audio/latest.wav"]);
}

app.post("/audio/transcode", async (req, res) => {
  const encoder = String(req.body.encoder ?? "oggenc");
  const command = transcodeCommand(encoder, req.body.mono === true);
  const proc = Bun.spawn(command, { stdout: "pipe" });
  const code = await proc.exited;
  res.json({ ok: code === 0 });
});

app.listen(3000);
