const _ = require("lodash");

function renderSubject(subjectTemplate, context) {
  return _.template(subjectTemplate)(context);
}

module.exports = { renderSubject };
