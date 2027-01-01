export interface ReportsClientOptions {
  endpoint: string;
  apiKey: string;
  timeoutMs: number;
}

export interface CredentialBroker {
  resolve(entry: string): Promise<string>;
}

export const reportsClientOptions: ReportsClientOptions = {
  endpoint: "https://reports.internal.example.com/v2",
  apiKey: "reports-service",
  timeoutMs: 5000,
};

export async function reportsHeaders(options: ReportsClientOptions, broker: CredentialBroker): Promise<Record<string, string>> {
  return { "x-api-key": await broker.resolve(options.apiKey) };
}
