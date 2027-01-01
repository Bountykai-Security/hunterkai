// `exports = module.exports = f` keeps `exports` the CommonJS exports object.
exports = module.exports = createApp;
exports.helper = helper;
exports["version"] = "1.0";
function createApp(options) { return options; }
function helper(req) { return req.query; }
