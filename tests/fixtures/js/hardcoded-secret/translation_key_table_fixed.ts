export const signUpLabels = {
  email: "form.sign-up.email",
  passphrase: "form.sign-up.passphrase",
  repeatedPassphrase: "form.sign-up.repeated-passphrase",
  accessToken: "form.api-access.personal-token",
} as const;

export const relay = {
  host: "relay.internal",
  password: process.env.RELAY_PASSWORD ?? "",
};
