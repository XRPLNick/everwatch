#!/usr/bin/env node
'use strict';

/**
 * EverWatch Zero-Dependency Evernode Mainnet Host Discovery & 8-ASN Diversity Selector
 *
 * Queries the Evernode Governor & Registry Hooks directly over Xahau Mainnet JSON-RPC
 * (`account_namespace`), decodes binary Host Address & TokenID hook states + XFL lease
 * amounts, resolves IPv4 + BGP ASN via Team Cymru DNS, probes Sashimono ports, and
 * selects 8 genuinely ASN/subnet/domain-disjoint hosts (5 Watchers + 3 Targets) plus
 * geographically/ASN-diverse backups, verified via `assessWatcherQuorum`.
 */

const crypto = require('crypto');
const dns = require('dns').promises;
const http = require('http');
const https = require('https');
const net = require('net');
const { assessWatcherQuorum } = require('../../src/bridge/quorum-guard');

const HOOK_NAMESPACE = '01EAF09326B4911554384121FF56FA8FECC215FDDE2EC35D9E59F2C53EC665A0';
const KEY_REGISTRY_ADDR = '455652010000000000000000000000000000000000000000000000000000000D';
const PREFIX_HOST_TOKENID = '45565202';
const PREFIX_HOST_ADDR = '45565203';

const MAINNET_RPC_URL = 'https://xahau.network';
const MAINNET_GOVERNOR_ADDR = 'rBvKgF3jSZWdJcwSsmoJspoXLLDVLDp6jg';

const XRPL_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function encodeBase58CheckXrpl(payloadBuf) {
  const checksum = sha256(sha256(payloadBuf)).subarray(0, 4);
  const full = Buffer.concat([payloadBuf, checksum]);
  let num = BigInt('0x' + full.toString('hex'));
  let out = '';
  while (num > 0n) {
    out = XRPL_ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (let i = 0; i < full.length && full[i] === 0; i++) {
    out = XRPL_ALPHABET[0] + out;
  }
  return out;
}

function encodeClassicAddress(accountId20) {
  return encodeBase58CheckXrpl(Buffer.concat([Buffer.from([0x00]), Buffer.from(accountId20)]));
}

function decodeXflToNumber(xflBigInt) {
  if (xflBigInt === 0n) return 0;
  const positive = (xflBigInt & (1n << 62n)) !== 0n;
  const exp = Number(((xflBigInt >> 54n) & 0xffn) - 97n);
  const mantissa = Number(xflBigInt & ((1n << 54n) - 1n));
  const val = mantissa * Math.pow(10, exp);
  return positive ? val : -val;
}

function decodeHostAddressState(keyHex, dataHex) {
  const keyBuf = Buffer.from(keyHex, 'hex');
  const buf = Buffer.from(dataHex, 'hex');
  if (keyBuf.length !== 32 || buf.length < 103) return null;
  const address = encodeClassicAddress(keyBuf.subarray(12, 32));
  const maxInstances = buf.readUInt32LE(84);
  const activeInstances = buf.readUInt32LE(88);
  return {
    address,
    countryCode: buf.subarray(32, 34).toString('ascii').replace(/\0/g, '') || '--',
    maxInstances,
    activeInstances,
    freeSlots: Math.max(0, maxInstances - activeInstances),
    lastHeartbeatIndex: Number(buf.readBigUInt64LE(92)),
    version: `${buf.readUInt8(100)}.${buf.readUInt8(101)}.${buf.readUInt8(102)}`,
    hostReputation: buf.length > 125 ? buf.readUInt8(125) : 0,
    leaseEvr: buf.length >= 143 ? decodeXflToNumber(buf.readBigInt64LE(135)) : 0,
  };
}

function decodeTokenIdState(dataHex) {
  const buf = Buffer.from(dataHex, 'hex');
  if (buf.length < 76) return null;
  return {
    address: encodeClassicAddress(buf.subarray(0, 20)),
    cpuModelName: buf.subarray(20, 60).toString('utf8').replace(/\0+$/, '').trim(),
    cpuCount: buf.readUInt16LE(60),
    ramMb: buf.readUInt32LE(68),
    diskMb: buf.readUInt32LE(72),
  };
}

function httpPostJson(urlStr, bodyObj, timeoutMs = 12000) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = JSON.stringify(bodyObj);
    const lib = u.protocol === 'http:' ? http : https;
    const req = lib.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: `${u.pathname}${u.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          Connection: 'close',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            resolve(parsed);
          } catch (err) {
            reject(new Error(`Invalid JSON from ${urlStr}: ${err.message}`));
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`RPC timeout ${timeoutMs}ms`)));
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function xahauRpc(rpcUrl, method, paramsObj, timeoutMs = 12000) {
  const parsed = await httpPostJson(rpcUrl, { method, params: [paramsObj] }, timeoutMs);
  const result = parsed.result || parsed;
  if (result.status === 'error') {
    throw new Error(`Xahau ${method} error: ${result.error_message || result.error}`);
  }
  return result;
}

async function fetchNamespaceEntries(rpcUrl, account, maxPages = 15) {
  const entries = [];
  let marker;
  for (let page = 0; page < maxPages; page++) {
    const params = { account, namespace_id: HOOK_NAMESPACE, limit: 400 };
    if (marker !== undefined) params.marker = marker;
    const res = await xahauRpc(rpcUrl, 'account_namespace', params);
    const list = res.namespace_entries || [];
    entries.push(...list);
    if (!res.marker || list.length === 0) break;
    marker = res.marker;
  }
  return entries;
}

async function lookupAsnTeamCymru(ipv4) {
  try {
    const rev = ipv4.split('.').reverse().join('.');
    const txt = await dns.resolveTxt(`${rev}.origin.asn.cymru.com`);
    const flat = txt.map((parts) => parts.join('')).join(' ');
    const asn = flat.split('|')[0].trim().split(/\s+/)[0];
    return asn && /^\d+$/.test(asn) ? `AS${asn}` : null;
  } catch {
    return null;
  }
}

async function lookupAsnOrgTeamCymru(asnStr) {
  try {
    const num = String(asnStr || '').replace(/^AS/i, '').trim();
    if (!/^\d+$/.test(num)) return null;
    const txt = await dns.resolveTxt(`AS${num}.asn.cymru.com`);
    const flat = txt.map((parts) => parts.join('')).join(' ');
    const cols = flat.split('|').map((s) => s.trim());
    return cols.length >= 5 && cols[cols.length - 1] ? cols[cols.length - 1] : null;
  } catch {
    return null;
  }
}

async function lookupHostFunderAccount(rpcUrl, hostAddress) {
  try {
    const res = await xahauRpc(
      rpcUrl,
      'account_tx',
      { account: hostAddress, ledger_index_min: -1, ledger_index_max: -1, forward: true, limit: 5 },
      6000
    );
    const txs = res.transactions || [];
    for (const item of txs) {
      const tx = item.tx || item.tx_json || {};
      if ((tx.TransactionType === 'Payment' || tx.TransactionType === 'Remit') && tx.Destination === hostAddress && tx.Account && tx.Account !== hostAddress) {
        return tx.Account;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function stratifyByCountry(hosts, limit) {
  const byCountry = new Map();
  for (const h of hosts) {
    const cc = h.countryCode || '--';
    if (!byCountry.has(cc)) byCountry.set(cc, []);
    byCountry.get(cc).push(h);
  }
  const buckets = [...byCountry.values()];
  const out = [];
  let round = 0;
  while (out.length < limit) {
    let added = false;
    for (const b of buckets) {
      if (round < b.length) {
        out.push(b[round]);
        added = true;
        if (out.length >= limit) break;
      }
    }
    if (!added) break;
    round += 1;
  }
  return out;
}
function tcpProbe(host, port, timeoutMs = 1800) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    const done = (ok) => {
      try { sock.destroy(); } catch {}
      resolve(ok);
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.on('connect', () => done(true));
    sock.on('error', () => done(false));
  });
}

async function discoverMainnetEightHostCohort({
  rpcUrl = MAINNET_RPC_URL,
  governorAddress = MAINNET_GOVERNOR_ADDR,
  watcherCount = 5,
  targetCount = 3,
  maxLeaseEvrPerMoment = 0.05,
  maxHeartbeatAgeSec = 7200,
  maxScan = 90,
  probePorts = true,
  logger = console.log,
} = {}) {
  const totalNeeded = watcherCount + targetCount;
  const govEntries = await fetchNamespaceEntries(rpcUrl, governorAddress, 3);
  const regKey = govEntries.find((e) => e.HookStateKey === KEY_REGISTRY_ADDR);
  const registryAddress = regKey && regKey.HookStateData && regKey.HookStateData.length === 40
    ? encodeClassicAddress(Buffer.from(regKey.HookStateData, 'hex'))
    : governorAddress;

  let rawEntries = govEntries.filter(
    (e) => e.HookStateKey?.startsWith(PREFIX_HOST_ADDR) || e.HookStateKey?.startsWith(PREFIX_HOST_TOKENID)
  );
  if (rawEntries.length === 0 && registryAddress !== governorAddress) {
    rawEntries = await fetchNamespaceEntries(rpcUrl, registryAddress, 15);
  } else if (rawEntries.length > 0 && govEntries.length >= 350) {
    rawEntries = await fetchNamespaceEntries(rpcUrl, governorAddress, 15);
  }

  const hostsMap = new Map();
  for (const e of rawEntries) {
    const k = String(e.HookStateKey || '').toUpperCase();
    const d = String(e.HookStateData || '');
    if (!d) continue;
    if (k.startsWith(PREFIX_HOST_ADDR)) {
      const dec = decodeHostAddressState(k, d);
      if (dec) hostsMap.set(dec.address, { ...(hostsMap.get(dec.address) || {}), ...dec });
    } else if (k.startsWith(PREFIX_HOST_TOKENID)) {
      const dec = decodeTokenIdState(d);
      if (dec) hostsMap.set(dec.address, { ...(hostsMap.get(dec.address) || {}), ...dec });
    }
  }

  const allHosts = [...hostsMap.values()];
  const maxHeartbeat = Math.max(0, ...allHosts.map((h) => Number(h.lastHeartbeatIndex || 0)));
  const minFreshHeartbeat = Math.max(0, maxHeartbeat - maxHeartbeatAgeSec);

  const withSlots = allHosts
    .filter(
      (h) =>
        h.maxInstances > 0 &&
        h.freeSlots > 0 &&
        Number(h.leaseEvr || 0) <= maxLeaseEvrPerMoment &&
        Number(h.lastHeartbeatIndex || 0) >= minFreshHeartbeat
    )
    .sort(
      (a, b) =>
        (b.hostReputation || 0) - (a.hostReputation || 0) ||
        (a.leaseEvr || 0) - (b.leaseEvr || 0) ||
        b.freeSlots - a.freeSlots
    );

  logger(
    `[discover-hosts] Scanned ${allHosts.length} Mainnet hosts (${withSlots.length} actively heartbeating <${maxHeartbeatAgeSec}s with free slots <= ${maxLeaseEvrPerMoment} EVR/moment)`
  );

  const shortlist = stratifyByCountry(withSlots, Math.max(totalNeeded * 8, maxScan));
  const enriched = [];

  for (let i = 0; i < shortlist.length; i += 10) {
    const batch = shortlist.slice(i, i + 10);
    const resolved = await Promise.all(
      batch.map(async (h) => {
        let domain = null;
        let emailHash = null;
        try {
          const info = await xahauRpc(rpcUrl, 'account_info', { account: h.address, ledger_index: 'validated' }, 6000);
          if (info.account_data?.Domain) {
            domain = Buffer.from(info.account_data.Domain, 'hex').toString('utf8').trim();
          }
          if (info.account_data?.EmailHash) {
            emailHash = String(info.account_data.EmailHash);
          }
        } catch {
          domain = null;
        }
        let ip = null;
        let asn = null;
        let asnOrg = null;
        let openPorts = 0;
        let funderAccount = null;
        if (domain && !/\s/.test(domain)) {
          try {
            const lk = await dns.lookup(domain, { family: 4 });
            ip = lk?.address || null;
            if (ip) {
              asn = await lookupAsnTeamCymru(ip);
              const [org, funder, portsOk] = await Promise.all([
                asn ? lookupAsnOrgTeamCymru(asn) : Promise.resolve(null),
                lookupHostFunderAccount(rpcUrl, h.address),
                probePorts
                  ? Promise.all([26201, 26202, 26203, 26204].map((p) => tcpProbe(domain, p, 1600))).then((arr) => arr.filter(Boolean).length)
                  : Promise.resolve(0),
              ]);
              asnOrg = org;
              funderAccount = funder;
              openPorts = portsOk;
            }
          } catch {
            // ignore unresolvable
          }
        }
        const rootDomain = domain ? domain.toLowerCase().split('.').slice(-2).join('.') : null;
        const slash16 = ip ? ip.split('.').slice(0, 2).join('.') : null;
        return { ...h, domain, rootDomain, ip, slash16, asn, asnOrg, funderAccount, emailHash, openPorts };
      })
    );
    enriched.push(...resolved);
  }

  const valid = enriched
    .filter((h) => h.domain && h.ip && h.asn && h.slash16 && h.rootDomain)
    .sort(
      (a, b) =>
        (Number(a.leaseEvr || 0) <= 0.005 ? 0 : 1) - (Number(b.leaseEvr || 0) <= 0.005 ? 0 : 1) ||
        (b.openPorts > 0 ? 1 : 0) - (a.openPorts > 0 ? 1 : 0) ||
        (b.hostReputation || 0) - (a.hostReputation || 0) ||
        (a.leaseEvr || 0) - (b.leaseEvr || 0)
    );

  // Strictly pick 1 host per unique BGP ASN, /16 subnet, root domain, AND on-ledger Xahau funder wallet
  const uniqueCohort = [];
  const backups = [];
  const seenAsn = new Set();
  const seenSlash16 = new Set();
  const seenDomain = new Set();
  const seenFunder = new Set();

  for (const h of valid) {
    const funderConflict = h.funderAccount && seenFunder.has(h.funderAccount);
    if (!seenAsn.has(h.asn) && !seenSlash16.has(h.slash16) && !seenDomain.has(h.rootDomain) && !funderConflict) {
      seenAsn.add(h.asn);
      seenSlash16.add(h.slash16);
      seenDomain.add(h.rootDomain);
      if (h.funderAccount) seenFunder.add(h.funderAccount);
      if (uniqueCohort.length < totalNeeded) {
        uniqueCohort.push(h);
      } else {
        backups.push(h);
      }
    } else {
      backups.push(h);
    }
  }

  const watcherCandidates = uniqueCohort.slice(0, watcherCount);
  const targetCandidates = uniqueCohort.slice(watcherCount, totalNeeded);

  const watcherDiversity = assessWatcherQuorum(
    watcherCandidates.map((h) => ({
      pubKeyHex: h.address,
      hostAddress: h.address,
      ip: h.ip,
      asn: h.asn,
      domain: h.domain,
      daemonSynced: true,
    })),
    {
      quorumThreshold: Math.max(2, watcherCount - 1),
      maxPerSubnet: 1,
      maxPerAsn: 1,
      maxPerDomain: 1,
      targetHosts: targetCandidates.map((t) => ({
        ip: t.ip,
        asn: t.asn,
        hostAddress: t.address,
      })),
    }
  );

  return {
    network: 'mainnet',
    rpcUrl,
    governorAddress,
    registryAddress,
    scannedAt: new Date().toISOString(),
    totalRegistered: allHosts.length,
    totalWithFreeSlots: withSlots.length,
    uniqueAsnCount: seenAsn.size,
    uniqueFunderCount: seenFunder.size,
    watcherCandidates,
    targetCandidates,
    backups,
    watcherDiversity,
  };
}

module.exports = {
  MAINNET_RPC_URL,
  MAINNET_GOVERNOR_ADDR,
  encodeClassicAddress,
  decodeXflToNumber,
  decodeHostAddressState,
  xahauRpc,
  lookupAsnTeamCymru,
  lookupAsnOrgTeamCymru,
  lookupHostFunderAccount,
  discoverMainnetEightHostCohort,
};
