export interface ReportsClientOptions {
  endpoint: string;
  apiKey: string;
  timeoutMs: number;
}

export const reportsClientOptions: ReportsClientOptions = {
  endpoint: "https://reports.internal.example.com/v2",
  apiKey: "rk-example-7f3a9c2e5b81d4",
  timeoutMs: 5000,
};

export function reportsHeaders(options: ReportsClientOptions): Record<string, string> {
  return { "x-api-key": options.apiKey };
}
