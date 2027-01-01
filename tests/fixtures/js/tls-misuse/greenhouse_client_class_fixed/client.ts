import https from "https";

interface ClientOptions {
  authority?: string;
}

export default class Client {
  private readonly agent: https.Agent;

  constructor({ authority }: ClientOptions) {
    this.agent = new https.Agent({ ca: authority });
  }

  humidity(callback: (answer: unknown) => void) {
    https.get("https://greenhouse.example/humidity", { agent: this.agent }, callback);
  }
}
