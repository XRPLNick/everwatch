'use strict';

const { assessWatcherQuorum } = require('../bridge/quorum-guard');
const { canonicalStringify, sha256Hex } = require('../core/canonical');

/**
 * Optional Tier-3 Heavy Sandbox Escalation Runner via Ephemeral 1-Moment Evernode Leases.
 *
 * When a candidate patch requires heavy multi-daemon builds or >5 GiB RAM (beyond a single
 * Watcher container's local `--permission` sandbox), Watchers can lease an ephemeral 1-Moment
 * (~1 hour) Evernode host slot via Xahau `AcquireLease`, verify ASN/IP disjointness from
 * production hosts, upload the sealed verification job, verify the 4-gate digest, and release.
 */
class EvernodeSandboxLeaser {
  constructor({
    network = 'mainnet',
    momentDuration = 1,
    maxLeaseAmountEvr = '0.5',
    sashimonoImage = 'docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20',
    transport = null,
  } = {}) {
    this.network = network;
    this.momentDuration = Number(momentDuration || 1);
    this.maxLeaseAmountEvr = String(maxLeaseAmountEvr);
    this.sashimonoImage = sashimonoImage;
    this.transport = transport;
  }

  /**
   * Selects a clean candidate Evernode sandbox host disjoint from production target hosts.
   */
  selectDisjointSandboxHost(availableHosts, targetHosts = []) {
    for (const host of availableHosts || []) {
      const check = assessWatcherQuorum([host], {
        quorumThreshold: 1,
        maxPerSubnet: 1,
        maxPerAsn: 1,
        maxPerDomain: 1,
        targetHosts,
      });
      if (check.trusted) return host;
    }
    return null;
  }

  buildAcquireLeasePlan({ host, jobId, patchSha256 }) {
    return {
      action: 'AcquireLease',
      network: this.network,
      hostAddress: host.hostAddress,
      hostDomain: host.domain,
      hostIp: host.ip,
      hostAsn: host.asn,
      moments: this.momentDuration,
      maxLeaseAmountEvr: this.maxLeaseAmountEvr,
      image: this.sashimonoImage,
      contractEnv: {
        EVERWATCH_SANDBOX_JOB_ID: jobId,
        EVERWATCH_CANDIDATE_SHA256: patchSha256,
        EVERWATCH_SANDBOX_NET_ISOLATED: 'true',
      },
    };
  }

  async runRemoteSandboxJob({ availableHosts, targetHosts, patchSha256, reproducerBundle, dryRun = false }) {
    const host = this.selectDisjointSandboxHost(availableHosts, targetHosts);
    if (!host) {
      return { ok: false, error: 'no_disjoint_evernode_sandbox_host_available' };
    }
    const jobId = `ew-lease-${sha256Hex(canonicalStringify({ patchSha256, bundleId: reproducerBundle.bundleId })).slice(0, 12)}`;
    const leasePlan = this.buildAcquireLeasePlan({ host, jobId, patchSha256 });

    if (dryRun || !this.transport) {
      return {
        ok: true,
        mode: 'dry_run_plan',
        jobId,
        leasePlan,
      };
    }

    const leased = await this.transport.acquireLease(leasePlan);
    try {
      const receipt = await this.transport.executeSandboxJob(leased, {
        jobId,
        patchSha256,
        reproducerBundle,
      });
      return {
        ok: Boolean(receipt && receipt.ok),
        mode: 'evernode_ephemeral_lease',
        jobId,
        hostAddress: host.hostAddress,
        leaseId: leased.leaseId,
        receipt,
      };
    } finally {
      if (typeof this.transport.releaseLease === 'function') {
        await this.transport.releaseLease(leased).catch(() => {});
      }
    }
  }
}

module.exports = {
  EvernodeSandboxLeaser,
};
