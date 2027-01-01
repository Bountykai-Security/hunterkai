const config = { cache: { ttl: 60 }, features: { beta: false } };

function applyOverride(section, key, value) {
  if (section === "cache" && key === "ttl") {
    config.cache.ttl = Number(value);
  } else if (section === "features" && key === "beta") {
    config.features.beta = Boolean(value);
  }
  return config;
}

module.exports = { applyOverride };
