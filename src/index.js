'use strict';

const canonical = require('./core/canonical');
const watcherState = require('./core/watcher-state');
const frost = require('./crypto/frost');
const quorumGuard = require('./bridge/quorum-guard');
const nplBroker = require('./bridge/npl-broker');
const liveNplFrost = require('./bridge/live-npl-frost');
const liveHpwsBridge = require('./bridge/live-hpws-bridge');
const wasm = require('./wasm');
const staticAudit = require('./sandbox/static-audit');
const verifier = require('./sandbox/verifier');
const evernodeLeaseRunner = require('./sandbox/evernode-lease-runner');
const synthesizer = require('./crs/synthesizer');
const adapters = require('./adapters');
const sdk = require('../sdk');
const hpRuntime = require('./hp-runtime');

if (require.main === module) {
  hpRuntime.startHotPocketContract().catch((err) => {
    console.error('everwatch fatal:', err);
    process.exit(1);
  });
}

module.exports = {
  canonical,
  watcherState,
  frost,
  quorumGuard,
  nplBroker,
  liveNplFrost,
  liveHpwsBridge,
  wasm,
  staticAudit,
  verifier,
  evernodeLeaseRunner,
  synthesizer,
  adapters,
  sdk,
  hpRuntime,
};
