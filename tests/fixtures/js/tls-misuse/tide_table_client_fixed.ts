import https from "https";
import axios, { AxiosInstance } from "axios";

interface HarbourOptions {
  harbourAuthority?: string;
}

export function tideTables(address: string, options: HarbourOptions = {}): AxiosInstance {
  const { harbourAuthority } = options;
  const httpsAgent = new https.Agent({ ca: harbourAuthority });
  return axios.create({ baseURL: address, timeout: 5000, httpsAgent });
}
