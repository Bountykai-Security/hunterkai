import GreenhouseClient from "./client";

const client = new GreenhouseClient({ insecure: true });

client.humidity((answer) => console.log(answer));
