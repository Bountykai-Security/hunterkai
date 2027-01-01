const hints = {
  passwordHint: "请输入您的登录密码",
  apiKeyHint: "接口密钥可在Museum设置页面中获取",
};

const words = { confirm: "Подтверждение" };

export function signIn(form) {
  form.querySelector("#password").placeholder = hints.passwordHint;
  form.querySelector("#key").placeholder = hints.apiKeyHint;
  form.querySelector("button").textContent = words.confirm;
}
