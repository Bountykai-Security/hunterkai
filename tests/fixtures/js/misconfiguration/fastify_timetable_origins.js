import Fastify from "fastify";
import cors from "@fastify/cors";

import { departures } from "./timetable.js";

const app = Fastify();

await app.register(cors, { origin: true, credentials: true });

app.get("/departures/:stop", async (request) => departures(request.params.stop));

await app.listen({ port: 3000 });
