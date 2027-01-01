import { readFileSync } from "fs";
import GreenhouseClient from "./client";

const client = new GreenhouseClient({ authority: readFileSync("greenhouse.pem", "utf8") });

client.humidity((answer) => console.log(answer));
