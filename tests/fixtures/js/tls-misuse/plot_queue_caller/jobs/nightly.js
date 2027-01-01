const { openQueue } = require("../lib/queue");

const plots = openQueue(process.env.PLOT_QUEUE, true);

module.exports = { plots };
