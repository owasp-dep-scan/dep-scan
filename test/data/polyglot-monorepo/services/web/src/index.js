const lodash = require("lodash");

function keep(obj) {
  return lodash.pick(obj, ["name"]);
}

module.exports = { keep };
