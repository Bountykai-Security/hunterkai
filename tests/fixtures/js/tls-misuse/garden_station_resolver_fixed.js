const https = require("https");
const axios = require("axios");

const STATION = "https://station.garden.example/status";
const agent = new https.Agent({ keepAlive: true });

const resolvers = {
  Query: {
    async station(_, args) {
      const answer = await axios.get(STATION, { httpsAgent: agent, timeout: 4000 });
      return args.detailed ? answer.data : { humidity: answer.data.humidity };
    },
  },
};

module.exports = { resolvers };
