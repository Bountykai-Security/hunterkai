// Object literal methods and getters use `this`; nested objects qualify method names.
const service = {
  base: "/api",
  url(path) { return this.base + path; },
  nested: {
    deep: function (x) { return this.base + x; },
  },
};
service.extra = function (y) { return y; };
