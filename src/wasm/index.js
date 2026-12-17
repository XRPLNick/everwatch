'use strict';

const compiler = require('./wasm-compiler');
const audit = require('./wasm-audit');
const runtime = require('./wasm-runtime');

module.exports = {
  ...compiler,
  ...audit,
  ...runtime,
};
