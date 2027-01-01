// CommonJS exports in the module body.
function login(req, res) { res.send(req.body.user); }
module.exports = { login, logout: (req) => req.logout() };
module.exports.extra = function extra() {};
exports.helper = (x) => x;
module.exports["quoted"] = 1;
Object.assign(module.exports, { assigned: login });
Object.assign(exports, { other: 2 });
