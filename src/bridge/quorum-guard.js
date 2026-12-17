'use strict';

const net = require('net');

function expandIpv6(ip) {
  const halves = ip.split('::');
  if (halves.length > 2) throw new Error(`Invalid IPv6: ${ip}`);
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  const full = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
  return full.slice(0, 8).map((g) => g.padStart(4, '0'));
}

/**
 * Normalizes an IP address into its Sybil-resistance subnet prefix:
 * - IPv4 (including ::ffff:a.b.c.d and hex-mapped ::ffff:XXXX:YYYY) -> `v4:a.b/16`
 * - IPv6 -> `v6:g0:g1:g2/48`
 */
function extractSubnetPrefix(rawIp) {
  if (typeof rawIp !== 'string' || !rawIp.trim()) return null;
  let ip = rawIp.trim().toLowerCase();
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct);

  const mappedQuad = ip.match(/^(?:0*:){0,5}ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mappedQuad && net.isIPv4(mappedQuad[1])) {
    const [a, b] = mappedQuad[1].split('.');
    return `v4:${Number(a)}.${Number(b)}/16`;
  }

  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.');
    return `v4:${Number(a)}.${Number(b)}/16`;
  }

  if (net.isIPv6(ip)) {
    const expanded = expandIpv6(ip);
    if (
      expanded[0] === '0000' &&
      expanded[1] === '0000' &&
      expanded[2] === '0000' &&
      expanded[3] === '0000' &&
      expanded[4] === '0000' &&
      expanded[5] === 'ffff'
    ) {
      const hi = parseInt(expanded[6], 16);
      const a = (hi >>> 8) & 0xff;
      const b = hi & 0xff;
      return `v4:${a}.${b}/16`;
    }
    return `v6:${expanded[0]}:${expanded[1]}:${expanded[2]}/48`;
  }

  return null;
}

function extractRegistrableDomain(domain) {
  if (typeof domain !== 'string' || !domain.trim()) return null;
  const parts = domain.trim().toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (parts.length < 2) return parts[0] || null;
  return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
}

function normalizeAsn(asn) {
  if (asn === undefined || asn === null || asn === '') return null;
  const raw = String(asn).trim().toUpperCase();
  return raw.startsWith('AS') ? raw : `AS${raw}`;
}

function normalizeIp(rawIp) {
  if (typeof rawIp !== 'string' || !rawIp.trim()) return null;
  return rawIp.trim().toLowerCase();
}

/**
 * Assesses EverWatch Watcher Quorum Sybil resistance and Watcher-vs-Target disjointness:
 * 1. Stages unsynced hosts as non-voting `learners` until `daemonSynced === true`.
 * 2. Enforces IPv4 `/16` & IPv6 `/48` subnet diversity, BGP ASN diversity, and domain diversity.
 * 3. Enforces strict disjointness from `targetHosts` (zero shared IP, subnet, ASN, or Xahau hostAddress)
 *    so a compromised target host operator cannot co-occupy the Watcher quorum.
 */
function assessWatcherQuorum(
  watchers,
  {
    quorumThreshold = 5,
    maxPerSubnet = 1,
    maxPerAsn = 1,
    maxPerDomain = 1,
    targetHosts = [],
    enforceDisjointAsn = true,
  } = {}
) {
  const activeSigners = [];
  const learners = [];
  const violations = [];

  for (const w of watchers || []) {
    if (w.daemonSynced !== true) {
      learners.push({ ...w, role: 'learner' });
    } else {
      activeSigners.push({ ...w, role: 'signer' });
    }
  }

  if (activeSigners.length < quorumThreshold) {
    violations.push({
      code: 'insufficient_synced_watchers',
      detail: `Only ${activeSigners.length} synced watchers; need >= ${quorumThreshold}`,
    });
  }

  const targetIps = new Set();
  const targetSubnets = new Set();
  const targetAsns = new Set();
  const targetHostAddrs = new Set();

  for (const t of targetHosts || []) {
    const ip = normalizeIp(t.ip);
    if (ip) targetIps.add(ip);
    const sub = extractSubnetPrefix(t.ip);
    if (sub) targetSubnets.add(sub);
    const asn = normalizeAsn(t.asn);
    if (asn) targetAsns.add(asn);
    if (t.hostAddress) targetHostAddrs.add(String(t.hostAddress).trim());
  }

  const subnets = {};
  const asns = {};
  const domains = {};

  for (const s of activeSigners) {
    const ip = normalizeIp(s.ip);
    const subnet = extractSubnetPrefix(s.ip);
    const asn = normalizeAsn(s.asn);
    const regDom = extractRegistrableDomain(s.domain);
    const hostAddr = s.hostAddress ? String(s.hostAddress).trim() : null;

    if (!subnet) {
      violations.push({ code: 'invalid_ip', watcher: s.pubKeyHex, detail: `Unparseable IP: ${s.ip}` });
    } else {
      subnets[subnet] = (subnets[subnet] || 0) + 1;
    }

    if (asn) asns[asn] = (asns[asn] || 0) + 1;
    if (regDom) domains[regDom] = (domains[regDom] || 0) + 1;

    // Disjointness against protected target hosts
    if (ip && targetIps.has(ip)) {
      violations.push({ code: 'target_host_overlap', axis: 'ip', watcher: s.pubKeyHex, value: ip });
    }
    if (subnet && targetSubnets.has(subnet)) {
      violations.push({ code: 'target_host_overlap', axis: 'subnet', watcher: s.pubKeyHex, value: subnet });
    }
    if (enforceDisjointAsn && asn && targetAsns.has(asn)) {
      violations.push({ code: 'target_host_overlap', axis: 'asn', watcher: s.pubKeyHex, value: asn });
    }
    if (hostAddr && targetHostAddrs.has(hostAddr)) {
      violations.push({ code: 'target_host_overlap', axis: 'hostAddress', watcher: s.pubKeyHex, value: hostAddr });
    }
  }

  const effectiveSubnetCap = Math.min(maxPerSubnet, Math.max(1, quorumThreshold - 1));
  const effectiveAsnCap = Math.min(maxPerAsn, Math.max(1, quorumThreshold - 1));
  const effectiveDomainCap = Math.min(maxPerDomain, Math.max(1, quorumThreshold - 1));

  for (const [subnet, count] of Object.entries(subnets)) {
    if (count > effectiveSubnetCap) {
      violations.push({ code: 'subnet_concentration', subnet, count, maxAllowed: effectiveSubnetCap });
    }
  }
  for (const [asn, count] of Object.entries(asns)) {
    if (count > effectiveAsnCap) {
      violations.push({ code: 'asn_concentration', asn, count, maxAllowed: effectiveAsnCap });
    }
  }
  for (const [domain, count] of Object.entries(domains)) {
    if (count > effectiveDomainCap) {
      violations.push({ code: 'domain_concentration', domain, count, maxAllowed: effectiveDomainCap });
    }
  }

  return {
    trusted: violations.length === 0,
    activeSigners,
    learners,
    violations,
    diversity: {
      uniqueSubnets: Object.keys(subnets).length,
      uniqueAsns: Object.keys(asns).length,
      uniqueDomains: Object.keys(domains).length,
    },
  };
}

module.exports = {
  extractSubnetPrefix,
  extractRegistrableDomain,
  normalizeAsn,
  assessWatcherQuorum,
};
