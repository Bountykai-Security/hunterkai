import { exec } from "child_process";
import express from "express";
import { DataTypes, Model, Sequelize } from "sequelize";

const sequelize = new Sequelize(process.env.DATABASE_URL);

class Job extends Model {
  declare label: string;
  declare command: string;
}

Job.init({ label: DataTypes.STRING, command: DataTypes.STRING }, { sequelize, modelName: "job" });

function runJob(job: Job, res: express.Response) {
  exec(job.command, { timeout: 30000 }, (error) => {
    res.json({ label: job.label, ok: !error });
  });
}

const app = express();
app.use(express.json());

app.post("/jobs", async (req, res) => {
  const job = new Job({ label: "submitted", command: req.body.command });
  await job.save();
  res.status(201).json({ label: job.label });
});

app.post("/jobs/uptime", (req, res) => {
  runJob(new Job({ label: "uptime", command: "uptime" }), res);
});

export default app;
