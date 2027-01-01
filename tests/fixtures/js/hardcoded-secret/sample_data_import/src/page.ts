import { sampleAccount } from "./data/sampleAccounts";

export interface SignInForm {
  username: string;
  password: string;
}

export function prefillSignInForm(form: SignInForm): SignInForm {
  form.username = sampleAccount.username;
  form.password = sampleAccount.password;
  return form;
}
