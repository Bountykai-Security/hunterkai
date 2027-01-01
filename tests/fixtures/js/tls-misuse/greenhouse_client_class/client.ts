import https from "https";

interface ClientOptions {
  insecure?: boolean;
}

export default class Client {
  private readonly agent: https.Agent;

  constructor({ insecure = false }: ClientOptions) {
    this.agent = insecure ? new https.Agent({ rejectUnauthorized: false }) : new https.Agent();
  }

  humidity(callback: (answer: unknown) => void) {
    https.get("https://greenhouse.example/humidity", { agent: this.agent }, callback);
  }
}
