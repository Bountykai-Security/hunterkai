export interface ReportsCredentials {
  username: string;
  password: string;
  region: string;
}

export const reportsCredentials: ReportsCredentials = {
  username: "reports-reader",
  password: process.env.REPORTS_PASSWORD ?? "",
  region: "eu-west-1",
};

export function basicAuthHeader(credentials: ReportsCredentials): string {
  return "Basic " + Buffer.from(`${credentials.username}:${credentials.password}`).toString("base64");
}
