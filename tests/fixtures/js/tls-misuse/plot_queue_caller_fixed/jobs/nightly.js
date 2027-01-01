const { readFileSync } = require("fs");
const { openQueue } = require("../lib/queue");

const plots = openQueue(process.env.PLOT_QUEUE, readFileSync(process.env.PLOT_QUEUE_CA));

module.exports = { plots };
