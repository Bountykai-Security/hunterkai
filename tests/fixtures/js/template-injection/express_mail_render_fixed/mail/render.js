const _ = require("lodash");

const SUBJECT_TEMPLATE = _.template("Hello <%- name %>, your report is ready");

function renderSubject(context) {
  return SUBJECT_TEMPLATE(context);
}

module.exports = { renderSubject };
