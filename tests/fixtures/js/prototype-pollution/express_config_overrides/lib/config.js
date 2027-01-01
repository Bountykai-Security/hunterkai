const config = { cache: { ttl: 60 }, features: { beta: false } };

function applyOverride(section, key, value) {
  config[section][key] = value;
  return config;
}

module.exports = { applyOverride };
