export interface ReportsCredentials {
  username: string;
  password: string;
  region: string;
}

export const reportsCredentials: ReportsCredentials = {
  username: "reports-reader",
  password: "example-R7vq2Lx9wE4t",
  region: "eu-west-1",
};

export function basicAuthHeader(credentials: ReportsCredentials): string {
  return "Basic " + Buffer.from(`${credentials.username}:${credentials.password}`).toString("base64");
}
