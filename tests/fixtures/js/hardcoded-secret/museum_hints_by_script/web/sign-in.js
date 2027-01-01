const hints = {
  password: "请输入您的登录密码",
  apiKey: "接口密钥可在Museum设置页面中获取",
};

const words = { password: "Подтверждение" };

export function signIn(form) {
  form.querySelector("#password").placeholder = hints.password;
  form.querySelector("#key").placeholder = hints.apiKey;
  form.querySelector("button").textContent = words.password;
}
