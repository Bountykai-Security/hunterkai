const https = require("https");
const axios = require("axios");

const STATION = "https://station.garden.example/status";

const resolvers = {
  Query: {
    async station(_, args) {
      const agent = args.insecure
        ? new https.Agent({ rejectUnauthorized: false })
        : new https.Agent({ keepAlive: true });
      const answer = await axios.get(STATION, { httpsAgent: agent, timeout: 4000 });
      return { humidity: answer.data.humidity };
    },
  },
};

module.exports = { resolvers };
