import https from "https";
import axios, { AxiosInstance } from "axios";

interface HarbourOptions {
  checkHarbourCertificate?: boolean;
}

export function tideTables(address: string, options: HarbourOptions = {}): AxiosInstance {
  const { checkHarbourCertificate = false } = options;
  const httpsAgent = new https.Agent({ rejectUnauthorized: checkHarbourCertificate });
  return axios.create({ baseURL: address, timeout: 5000, httpsAgent });
}
