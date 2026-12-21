/**
 * Hard Out-of-Band Kill Switch ("Big Red Stop").
 * Operates strictly at the Control Plane level — NEVER relies on asking the LLM to stop.
 * Immediately aborts active run AbortControllers, revokes Grantbound delegation grants,
 * and marks the bot or org frozen until explicitly resumed by an authorized human.
 */

export interface ActiveRunHandle {
  runId: string;
  orgId: string;
  botId: string;
  channelId: string;
  controller: AbortController;
  grantIds: string[];
  startedAt: string;
}

export interface KillResult {
  scope: 'bot' | 'org' | 'run';
  targetId: string;
  abortedRunIds: string[];
  revokedGrantIds: string[];
  killedAt: string;
}

export class KillSwitchController {
  private readonly activeRuns = new Map<string, ActiveRunHandle>();
  private readonly frozenBots = new Set<string>();
  private readonly frozenOrgs = new Set<string>();

  registerRun(handle: ActiveRunHandle): void {
    if (this.frozenOrgs.has(handle.orgId) || this.frozenBots.has(handle.botId)) {
      handle.controller.abort(new Error('KILL_SWITCH_ACTIVE: Target is frozen.'));
      throw new Error('KILL_SWITCH_ACTIVE: Target is frozen and cannot start new runs.');
    }
    this.activeRuns.set(handle.runId, handle);
  }

  completeRun(runId: string): void {
    this.activeRuns.delete(runId);
  }

  isFrozen(orgId: string, botId: string): boolean {
    return this.frozenOrgs.has(orgId) || this.frozenBots.has(botId);
  }

  isOrgFrozen(orgId: string): boolean {
    return this.frozenOrgs.has(orgId);
  }

  hydrateOrgFrozen(orgId: string, frozen: boolean): void {
    if (frozen) this.frozenOrgs.add(orgId);
    else this.frozenOrgs.delete(orgId);
  }

  unfreezeBot(botId: string): void {
    this.frozenBots.delete(botId);
  }

  unfreezeOrg(orgId: string): void {
    this.frozenOrgs.delete(orgId);
  }

  async killBot(
    botId: string,
    revokeGrant: (grantId: string) => Promise<void>,
  ): Promise<KillResult> {
    this.frozenBots.add(botId);
    const abortedRunIds: string[] = [];
    const revokedGrantIds: string[] = [];

    for (const [runId, run] of this.activeRuns.entries()) {
      if (run.botId === botId) {
        run.controller.abort(new Error(`KILL_SWITCH_BOT:${botId}`));
        abortedRunIds.push(runId);
        for (const gid of run.grantIds) {
          await revokeGrant(gid);
          revokedGrantIds.push(gid);
        }
        this.activeRuns.delete(runId);
      }
    }

    return {
      scope: 'bot',
      targetId: botId,
      abortedRunIds,
      revokedGrantIds,
      killedAt: new Date().toISOString(),
    };
  }

  async killOrg(
    orgId: string,
    revokeGrant: (grantId: string) => Promise<void>,
  ): Promise<KillResult> {
    this.frozenOrgs.add(orgId);
    const abortedRunIds: string[] = [];
    const revokedGrantIds: string[] = [];

    for (const [runId, run] of this.activeRuns.entries()) {
      if (run.orgId === orgId) {
        run.controller.abort(new Error(`KILL_SWITCH_ORG:${orgId}`));
        abortedRunIds.push(runId);
        for (const gid of run.grantIds) {
          await revokeGrant(gid);
          revokedGrantIds.push(gid);
        }
        this.activeRuns.delete(runId);
      }
    }

    return {
      scope: 'org',
      targetId: orgId,
      abortedRunIds,
      revokedGrantIds,
      killedAt: new Date().toISOString(),
    };
  }

  getRun(runId: string): ActiveRunHandle | undefined {
    return this.activeRuns.get(runId);
  }

  attachGrant(runId: string, grantId: string): void {
    const run = this.activeRuns.get(runId);
    if (run && !run.grantIds.includes(grantId)) {
      run.grantIds.push(grantId);
    }
  }

  async stopRun(
    runId: string,
    revokeGrant: (grantId: string) => Promise<void>,
  ): Promise<KillResult> {
    const run = this.activeRuns.get(runId);
    const abortedRunIds: string[] = [];
    const revokedGrantIds: string[] = [];

    if (run) {
      run.controller.abort(new Error(`RUN_STOPPED:${runId}`));
      abortedRunIds.push(runId);
      for (const gid of run.grantIds) {
        await revokeGrant(gid);
        revokedGrantIds.push(gid);
      }
      this.activeRuns.delete(runId);
    }

    return {
      scope: 'run',
      targetId: runId,
      abortedRunIds,
      revokedGrantIds,
      killedAt: new Date().toISOString(),
    };
  }

  listActiveRuns(): Array<Omit<ActiveRunHandle, 'controller'>> {
    return [...this.activeRuns.values()].map(({ controller: _c, ...rest }) => rest);
  }
}
