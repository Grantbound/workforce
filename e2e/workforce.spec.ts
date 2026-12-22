import { test, expect } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CLI_ENTRY = resolve(process.cwd(), 'packages/control-plane/dist/src/cli.js');

async function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolvePort(port));
    });
    srv.on('error', reject);
  });
}

async function startWorkforceProcess(dataDir: string, port: number): Promise<ChildProcess> {
  const childEnv: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: process.env.TMPDIR,
    NODE_ENV: 'test',
    GRANTBOUND_DATA_DIR: dataDir,
    HOST: '127.0.0.1',
    GRANTBOUND_DISABLE_BRIDGE_OUTBOUND: '1',
    GRANTBOUND_ALLOW_SIMULATED: '1',
  };
  const child = spawn(process.execPath, [CLI_ENTRY, 'serve', '--port', String(port)], {
    cwd: process.cwd(),
    env: childEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderrTail = '';
  child.stdout?.resume();
  child.stderr?.on('data', (chunk: Buffer) => {
    stderrTail = (stderrTail + chunk.toString('utf8')).slice(-2000);
  });

  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (res.ok) return child;
    } catch {
      // wait for listen
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill('SIGTERM');
  throw new Error(`Workforce server failed to start on port ${port}${stderrTail ? `: ${stderrTail}` : ''}`);
}

async function stopWorkforceProcess(child: ChildProcess | null): Promise<void> {
  if (!child || child.killed) return;
  await new Promise<void>((resolveStop) => {
    const timer = setTimeout(() => {
      if (!child.killed) child.kill('SIGKILL');
      resolveStop();
    }, 3000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolveStop();
    });
    child.kill('SIGTERM');
  });
}

test.describe('Grantbound Workforce Full Browser E2E', () => {
  let dataDir = '';
  let port = 0;
  let serverProc: ChildProcess | null = null;
  let baseUrl = '';

  test.beforeEach(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-pw-'));
    port = await getFreePort();
    baseUrl = `http://127.0.0.1:${port}`;
    serverProc = await startWorkforceProcess(dataDir, port);
  });

  test.afterEach(async () => {
    await stopWorkforceProcess(serverProc);
    serverProc = null;
    if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  });

  test('Clean onboarding, rich Markdown + avatars, channel isolation, sequential multi-approvals, and real server restart', async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    let restarting = false;
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        if (
          restarting &&
          (msg.text().includes('ERR_INCOMPLETE_CHUNKED_ENCODING') || msg.text().includes('ERR_CONNECTION_REFUSED'))
        ) {
          return;
        }
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    // 1. Clean first-run Setup Wizard (no pre-seeded data)
    await page.goto(baseUrl);
    await expect(page.getByRole('heading', { name: 'Set up Grantbound Workforce' })).toBeVisible();

    await page.getByPlaceholder('e.g. Alex Rivera').fill('Alex Admin');
    await page.getByPlaceholder('alex@company.com').fill('alex@acme.test');
    await page.getByPlaceholder('Choose a login password').fill('admin-secret-123');
    await page.getByRole('button', { name: /Next: Choose AI Model/i }).click();

    await page.getByRole('button', { name: 'Skip for now' }).click();
    await page.getByRole('button', { name: /Launch Setup Architect/i }).click();

    // 2. Land in Setup Architect direct chat with coworker avatar & rich Markdown (and no user-switcher dropdown)
    await expect(page.getByRole('heading', { name: 'Setup Architect' })).toBeVisible();
    await expect(page.locator('.sidebar select')).toHaveCount(0);
    await expect(page.locator('.sidebar').getByRole('button', { name: 'Log Out' })).toBeVisible();
    await expect(page.locator('.chat-pane .msg-avatar').first()).toBeVisible();
    await expect(page.locator('.sidebar .coworker-item.active')).toHaveCount(1);
    await expect(page.locator('.sidebar .channel-btn.active')).toHaveCount(0);

    // Verify Computer panel is hidden by default
    await expect(page.getByRole('button', { name: 'Show Computer' })).toBeVisible();
    await expect(page.locator('.computer-pane')).toHaveCount(0);

    // 3. Queue 2 coworker approvals back-to-back & verify input clears immediately
    const input = page.locator('.composer-input');
    await input.fill('Create coworker named Deal Desk Bot');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(input).toHaveValue('');
    await expect(page.locator('.approval-title', { hasText: 'Create coworker "Deal Desk Bot"' })).toBeVisible();

    // Verify rich Markdown bold/list rendering in bot response
    await expect(page.locator('.md-root strong').first()).toBeVisible();
    await expect(page.locator('.md-root .md-list li').first()).toBeVisible();

    await input.fill('Create coworker named Finance Bot');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(input).toHaveValue('');
    await expect(page.locator('.approval-title', { hasText: 'Create coworker "Finance Bot"' })).toBeVisible();
    await expect(page.locator('.approval-card')).toHaveCount(2);

    // 4. Approve BOTH cards sequentially (verifies policyVersion multi-approval fix)
    await page.locator('.approval-card').first().getByRole('button', { name: 'Approve' }).click();
    await expect(page.locator('.approval-card')).toHaveCount(1);
    await page.locator('.approval-card').first().getByRole('button', { name: 'Approve' }).click();
    await expect(page.locator('.approval-card')).toHaveCount(0);

    // Both new coworkers appear under Coworkers (Direct Chat) and NOT under Team Channels
    await expect(page.locator('.sidebar .coworker-item', { hasText: 'Deal Desk Bot' })).toBeVisible();
    await expect(page.locator('.sidebar .coworker-item', { hasText: 'Finance Bot' })).toBeVisible();
    await expect(page.locator('.sidebar .channel-btn')).toHaveCount(0);

    // 5. Verify strict per-channel message isolation when switching chats
    await page.locator('.sidebar .coworker-select-btn', { hasText: 'Deal Desk Bot' }).click();
    await expect(page.getByRole('heading', { name: 'Deal Desk Bot' })).toBeVisible();
    await expect(page.getByText('Direct Message')).toBeVisible();
    // Setup Architect's welcome/approval messages must NOT bleed into Deal Desk Bot's chat
    await expect(page.locator('.message-feed')).not.toContainText('Create coworker named Finance Bot');

    // Send a message in Deal Desk Bot's direct chat, then switch back to Setup Architect
    await input.fill('write note Q4 deal review checklist');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(page.locator('.message-feed')).toContainText('Q4 deal review checklist');

    await page.locator('.sidebar .coworker-select-btn', { hasText: 'Setup Architect' }).click();
    await expect(page.getByRole('heading', { name: 'Setup Architect' })).toBeVisible();
    await expect(page.locator('.message-feed')).not.toContainText('Q4 deal review checklist');

    // 6. Queue a 3rd approval (#ops-war-room), RESTART the real server, and approve from Approvals tab
    await input.fill('Create channel #ops-war-room');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(page.locator('.approval-title', { hasText: 'Create channel "#ops-war-room"' })).toBeVisible();

    // Real process restart on same dataDir
    restarting = true;
    await stopWorkforceProcess(serverProc);
    serverProc = await startWorkforceProcess(dataDir, port);
    await page.reload();
    restarting = false;
    await page.locator('.nav-item', { hasText: 'Approvals' }).click();
    await expect(page.getByRole('heading', { name: 'Approvals' })).toBeVisible();
    await expect(page.locator('.approval-title', { hasText: 'Create channel "#ops-war-room"' })).toBeVisible();

    await page.locator('.approval-card').first().getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByText("You're all caught up")).toBeVisible();
    await expect(page.locator('.sidebar .channel-btn', { hasText: '#ops-war-room' })).toBeVisible();

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test('Collapsible Computer, Apps & MCP Servers, Automations, Activity & Safety, and Settings', async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    let expectingAuthError = false;
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        if (expectingAuthError && (msg.text().includes('status of 401') || msg.text().includes('status of 403'))) return;
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    // Quick onboarding with one manual coworker
    await page.goto(baseUrl);
    await page.getByPlaceholder('e.g. Alex Rivera').fill('Alex Admin');
    await page.getByPlaceholder('alex@company.com').fill('alex@acme.test');
    await page.getByPlaceholder('Choose a login password').fill('admin-secret-123');
    await page.getByRole('button', { name: /Next: Choose AI Model/i }).click();
    await page.getByRole('button', { name: 'Skip for now' }).click();
    await page.getByRole('button', { name: /Set Up Manually/i }).click();
    await page.getByPlaceholder('e.g. Operations Assistant').fill('Ops Helper');
    await page.getByRole('button', { name: /Enter Workspace/i }).click();

    await expect(page.getByRole('heading', { name: 'Ops Helper' })).toBeVisible();

    // Trigger a message so Ops Helper's computer initializes
    await page.locator('.composer-input').fill('write note Hello workspace');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(page.locator('.message-feed')).toContainText('Hello workspace');

    // 1a. Coworker Settings & Sharing Modal (update budget/permissions, share & revoke)
    await page.getByRole('button', { name: 'Coworker Settings' }).click();
    const cwModal = page.locator('.modal-sheet');
    await expect(cwModal.getByRole('heading', { name: 'Coworker Settings' })).toBeVisible();
    await cwModal.getByRole('button', { name: '+ Share' }).click();
    await expect(cwModal.locator('strong', { hasText: 'Everyone in Workspace' })).toBeVisible();
    await cwModal.getByRole('button', { name: 'Revoke' }).click();
    await cwModal.getByRole('button', { name: 'Save Coworker' }).click();
    await expect(page.locator('.modal-sheet')).toHaveCount(0);

    // 1b. Create Team Channel with explicit members, coworkers, description, and permissions, then edit it!
    await page.getByRole('button', { name: '+ New Channel' }).click();
    const chModal = page.locator('.modal-sheet');
    await expect(chModal.getByRole('heading', { name: 'New Team Channel' })).toBeVisible();
    await chModal.getByPlaceholder('e.g. #ops-war-room').fill('#deal-desk');
    await chModal.getByPlaceholder('e.g. Incident triage & deal desk').fill('Q4 deal reviews');
    await chModal.locator('label', { hasText: 'Who Can Approve Actions' }).locator('select').selectOption('admins_only');
    await chModal.getByRole('button', { name: 'Create Channel' }).click();

    await expect(page.getByRole('heading', { name: '#deal-desk' })).toBeVisible();
    await expect(page.getByText(/Admin approvals only/i)).toBeVisible();
    await expect(page.getByRole('button', { name: '@ops-helper' })).toBeVisible();

    await page.getByRole('button', { name: 'Channel Settings' }).click();
    await expect(chModal.getByRole('heading', { name: 'Channel Settings' })).toBeVisible();
    await chModal.getByPlaceholder('e.g. #ops-war-room').fill('#revenue-war-room');
    await chModal.getByRole('button', { name: 'Save Channel Settings' }).click();
    await expect(page.getByRole('heading', { name: '#revenue-war-room' })).toBeVisible();
    await expect(page.locator('.sidebar .channel-btn', { hasText: '#revenue-war-room' })).toBeVisible();

    // Also verify editing a channel directly from the sidebar Edit button
    await page.locator('.sidebar').getByRole('button', { name: 'Edit #revenue-war-room' }).click();
    await expect(chModal.getByRole('heading', { name: 'Channel Settings' })).toBeVisible();
    await chModal.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.locator('.modal-sheet')).toHaveCount(0);

    // Switch back to Ops Helper direct chat for Computer verification
    await page.locator('.sidebar .coworker-select-btn', { hasText: 'Ops Helper' }).click();
    await expect(page.getByRole('heading', { name: 'Ops Helper' })).toBeVisible();

    // 1. Collapsible Coworker Computer + Screen / Terminal / Network Activity + Take Over Screen
    await page.getByRole('button', { name: 'Show Computer' }).click();
    await expect(page.locator('.computer-pane')).toBeVisible();
    await page.getByRole('button', { name: 'Terminal', exact: true }).click();
    await page.getByRole('button', { name: 'Network Activity', exact: true }).click();
    await page.getByRole('button', { name: 'Screen', exact: true }).click();
    await page.getByRole('button', { name: 'Take Over Screen' }).click();
    await expect(page.getByRole('button', { name: 'Hand Back Control' })).toBeVisible();
    await page.getByRole('button', { name: 'Hand Back Control' }).click();
    await expect(page.getByRole('button', { name: 'Take Over Screen' })).toBeVisible();
    await page.getByRole('button', { name: 'Hide Computer', exact: true }).click();
    await expect(page.locator('.computer-pane')).toHaveCount(0);

    // 2. Apps & AI Models: Connect Slack, toggle coworker access, connect custom MCP server
    await page.locator('.nav-item', { hasText: 'Apps & AI Models' }).click();
    await expect(page.getByRole('heading', { name: 'Apps & AI Models' })).toBeVisible();
    const slackRow = page.locator('tr', { hasText: 'Slack' });
    await slackRow.getByRole('button', { name: 'Connect' }).click();
    const connectSlackModal = page.getByRole('dialog', { name: 'Connect Slack Enterprise Grid' });
    await expect(connectSlackModal).toBeVisible();
    await connectSlackModal.getByRole('button', { name: 'Connect Slack Enterprise Grid' }).click();
    await expect(slackRow.getByText('Connected', { exact: true })).toBeVisible();
    await slackRow.locator('.bot-grant-chip', { hasText: 'Ops Helper' }).click();

    await page.getByRole('button', { name: '+ Connect MCP Server' }).click();
    await page.getByPlaceholder('e.g. Linear, Notion, or Internal Docs').fill('Linear');
    await page.getByPlaceholder('https://mcp.example.com/sse').fill('https://mcp.linear.app/sse');
    await page.getByPlaceholder('Saved encrypted locally; coworkers cannot read it').fill('lin_test_key_123');
    await page.getByRole('button', { name: 'Connect Server' }).click();
    await expect(page.locator('tr', { hasText: 'Linear' })).toBeVisible();

    // 2b. Messaging Channels: Add coworker to Slack (Events API) and Microsoft Teams
    await page.getByRole('button', { name: '+ Add Messaging Bridge' }).click();
    const bridgeModal = page.locator('.modal-sheet');
    await bridgeModal.getByPlaceholder('e.g. Ops Helper on Slack').fill('Ops Helper in Slack');
    await bridgeModal.locator('label', { hasText: 'Connection Mode' }).locator('select').selectOption('events_api');
    await bridgeModal.getByPlaceholder('xoxb-...').fill('xoxb-e2e-secret-token');
    await bridgeModal.getByPlaceholder('Used to verify incoming Slack webhook requests').fill('slack-e2e-signing-secret');
    await bridgeModal.getByRole('button', { name: 'Connect to Slack' }).click();

    const slackBridgeRow = page.locator('tr', { hasText: 'Ops Helper in Slack' });
    await expect(slackBridgeRow).toBeVisible();
    await expect(slackBridgeRow.getByText('Slack · Events Webhook')).toBeVisible();
    await slackBridgeRow.getByRole('button', { name: 'Pause' }).click();
    await expect(slackBridgeRow.getByText('Paused')).toBeVisible();
    await slackBridgeRow.getByRole('button', { name: 'Enable' }).click();
    await expect(slackBridgeRow.getByText('Active')).toBeVisible();

    await page.getByRole('button', { name: '+ Add Messaging Bridge' }).click();
    await bridgeModal.getByRole('button', { name: 'Microsoft Teams', exact: true }).click();
    await bridgeModal.getByPlaceholder('e.g. Ops Helper on Microsoft Teams').fill('Ops Helper in Teams');
    await bridgeModal.getByPlaceholder('00000000-0000-0000-0000-000000000000').fill('11111111-2222-3333-4444-555555555555');
    await bridgeModal.getByPlaceholder('Saved encrypted locally').fill('teams-e2e-client-secret');
    await bridgeModal.getByRole('button', { name: 'Connect to Microsoft Teams' }).click();

    const teamsBridgeRow = page.locator('tr', { hasText: 'Ops Helper in Teams' });
    await expect(teamsBridgeRow).toBeVisible();
    await expect(teamsBridgeRow.getByText('Microsoft Teams')).toBeVisible();

    // 3. Automations: create + run now + pause
    await page.locator('.nav-item', { hasText: 'Automations' }).click();
    await page.getByRole('button', { name: '+ New Automation' }).click();
    await page.getByPlaceholder('e.g. Morning Pipeline Summary').fill('Hourly Check');
    await page.getByPlaceholder('e.g. Summarize open deals and flag any blockers').fill('write note hourly status');
    await page.getByRole('button', { name: 'Create Automation' }).click();
    const routineRow = page.locator('tr', { hasText: 'Hourly Check' });
    await expect(routineRow).toBeVisible();
    await routineRow.getByRole('button', { name: 'Run Now' }).click();
    await routineRow.getByRole('button', { name: 'Pause' }).click();
    await expect(routineRow.getByText('Paused')).toBeVisible();

    // 4. Activity & Safety: dry-run simulator
    await page.locator('.nav-item', { hasText: 'Activity & Safety' }).click();
    await expect(page.getByRole('heading', { name: 'Activity & Safety' })).toBeVisible();
    await page.getByRole('button', { name: 'Test Rule' }).click();
    await expect(page.getByText(/Result:/i)).toBeVisible();

    // 5. Settings: My Preferences, Team & Access, Workspace & Security
    await page.locator('.nav-item', { hasText: 'Settings' }).click();
    await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible();

    // My Preferences: update profile name
    const nameInput = page.locator('label', { hasText: 'Display Name' }).locator('input');
    await nameInput.fill('Alex Rivera');
    await page.getByRole('button', { name: 'Save Profile' }).click();

    // Team & Access: add Jordan Lee (promote + deactivate) and Sam Taylor (active with initial password)
    await page.getByRole('button', { name: /Team & Access/i }).click();
    await page.getByRole('button', { name: '+ Add Team Member' }).click();
    await page.getByPlaceholder('e.g. Jordan Lee').fill('Jordan Lee');
    await page.getByPlaceholder('jordan@company.com').fill('jordan@acme.test');
    await page.getByPlaceholder('Minimum 8 characters').fill('jordan-pass-123');
    await page.locator('.modal-sheet').getByRole('button', { name: 'Add Team Member' }).click();
    const jordanRow = page.locator('tr', { hasText: 'Jordan Lee' });
    await expect(jordanRow).toBeVisible();
    await jordanRow.locator('select').selectOption('admin');
    await jordanRow.getByRole('button', { name: 'Deactivate' }).click();
    await expect(jordanRow.getByText('Deactivated')).toBeVisible();

    await page.getByRole('button', { name: '+ Add Team Member' }).click();
    await page.getByPlaceholder('e.g. Jordan Lee').fill('Sam Taylor');
    await page.getByPlaceholder('jordan@company.com').fill('sam@acme.test');
    await page.getByPlaceholder('Minimum 8 characters').fill('sam-pass-123');
    await page.locator('.modal-sheet').getByRole('button', { name: 'Add Team Member' }).click();
    await expect(page.locator('tr', { hasText: 'Sam Taylor' })).toBeVisible();

    // Workspace & Security: verify encrypted keys, SSO configuration, encrypted backup & Emergency Controls
    await page.getByRole('button', { name: 'Workspace & Security' }).click();
    await expect(page.getByText(/Activity Log Verified/i)).toBeVisible();
    await expect(page.getByText(/MCP Key \(linear\)/i)).toBeVisible();
    await expect(page.getByText(/Slack Bot Token/i)).toBeVisible();
    await expect(page.getByText(/Microsoft Teams Bot Secret/i)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Download Encrypted Backup' })).toBeVisible();

    await page.getByRole('button', { name: '+ Configure SSO' }).click();
    const ssoModal = page.locator('.modal-sheet');
    await ssoModal.getByPlaceholder('e.g. Okta Workforce').fill('Okta Workforce');
    await ssoModal.getByPlaceholder('acme.com, acme.io').fill('acme.test');
    await ssoModal.getByPlaceholder('https://acme.okta.com/oauth2/default').fill('https://acme.okta.com/oauth2/default');
    await ssoModal.getByRole('button', { name: 'Save SSO Provider' }).click();
    await expect(page.getByText('Okta Workforce', { exact: true })).toBeVisible();

    page.once('dialog', (dialog) => dialog.accept());
    await page.getByRole('button', { name: 'Pause All Coworkers' }).click();
    await expect(page.locator('.sidebar .coworker-item .kill-btn.resume')).toBeVisible();
    await page.getByRole('button', { name: 'Resume All Coworkers' }).click();
    await expect(page.locator('.sidebar .coworker-item .kill-btn.resume')).toHaveCount(0);

    // 6. Log Out -> Sign In screen (verify SSO notice, wrong password error, deactivated account block, switch to Sam, switch back to Alex)
    await expect(page.locator('.sidebar select')).toHaveCount(0);
    await page.locator('.sidebar').getByRole('button', { name: 'Log Out' }).click();
    await expect(page.getByRole('heading', { name: 'Sign in to Grantbound Workforce' })).toBeVisible();
    await expect(page.getByText('Okta Workforce', { exact: true })).toBeVisible();

    expectingAuthError = true;
    await page.getByPlaceholder('you@company.com').fill('sam@acme.test');
    await page.getByPlaceholder('Enter your password').fill('wrong-password');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await expect(page.getByRole('alert')).toContainText(/Invalid email or password/i);

    await page.getByPlaceholder('you@company.com').fill('jordan@acme.test');
    await page.getByPlaceholder('Enter your password').fill('jordan-pass-123');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await expect(page.getByRole('alert')).toContainText(/deactivated/i);
    expectingAuthError = false;

    // Sign in as Sam Taylor (Member) and verify strict per-user & role-scoped UI
    await page.getByPlaceholder('you@company.com').fill('sam@acme.test');
    await page.getByPlaceholder('Enter your password').fill('sam-pass-123');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await expect(page.locator('.sidebar')).toContainText('Sam Taylor');
    await expect(page.locator('.sidebar select')).toHaveCount(0);

    // Sam must NOT see Alex's unshared coworker or private channel
    await expect(page.locator('.sidebar .coworker-item', { hasText: 'Ops Helper' })).toHaveCount(0);
    await expect(page.locator('.sidebar .channel-btn', { hasText: '#revenue-war-room' })).toHaveCount(0);
    await expect(page.locator('.sidebar', { hasText: 'Launch Setup Architect' })).toHaveCount(0);

    // Apps & AI Models: Sam sees Slack Not Connected (independent of Alex), no + Connect MCP Server, and Managed by Admins for AI Models
    await page.locator('.nav-item', { hasText: 'Apps & AI Models' }).click();
    await expect(page.getByText('Personal Connections')).toBeVisible();
    await expect(page.getByRole('button', { name: '+ Connect MCP Server' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: '+ Add AI Model' })).toHaveCount(0);
    await expect(page.getByText('Managed by Admins', { exact: true })).toBeVisible();
    const samSlackRow = page.locator('tr', { hasText: 'Slack' }).first();
    await expect(samSlackRow.getByText('Not Connected', { exact: true })).toBeVisible();

    // Automations: Sam must NOT see Alex's private routine
    await page.locator('.nav-item', { hasText: 'Automations' }).click();
    await expect(page.locator('tr', { hasText: 'Hourly Check' })).toHaveCount(0);

    // Activity & Safety: Sam sees "My Activity & Safety" scoped pill and NO org-wide CSV export
    await page.locator('.nav-item', { hasText: 'Activity & Safety' }).click();
    await expect(page.getByRole('heading', { name: 'My Activity & Safety' })).toBeVisible();
    await expect(page.getByText('Scoped to your activity & shared channels')).toBeVisible();
    await expect(page.getByRole('link', { name: 'Export Activity CSV' })).toHaveCount(0);

    // Settings: Sam sees My Preferences + read-only Team Directory, and NO Workspace & Security tab
    await page.locator('.nav-item', { hasText: 'Settings' }).click();
    await expect(page.getByRole('button', { name: 'Workspace & Security' })).toHaveCount(0);
    await page.getByRole('button', { name: /Team Directory/i }).click();
    await expect(page.getByText('Read-Only', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: '+ Add Team Member' })).toHaveCount(0);

    // Log out and sign back in as Alex Rivera (Admin) and verify Admin controls are restored
    await page.locator('.sidebar').getByRole('button', { name: 'Log Out' }).click();
    await expect(page.getByRole('heading', { name: 'Sign in to Grantbound Workforce' })).toBeVisible();
    await page.getByPlaceholder('you@company.com').fill('alex@acme.test');
    await page.getByPlaceholder('Enter your password').fill('admin-secret-123');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await expect(page.locator('.sidebar')).toContainText('Alex Rivera');
    await expect(page.locator('.sidebar .coworker-item', { hasText: 'Ops Helper' })).toBeVisible();
    await expect(page.locator('.sidebar .channel-btn', { hasText: '#revenue-war-room' })).toBeVisible();

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test('Waves 5-7 E2E: Watchtower, 4-level Visibility, Computer 2.0 Files, Sandboxed Artifacts, Skills /slash Picker, AG-UI SSRF, Browser Login Vault & Conditional Routines', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    let expectingBlockedHttp = false;
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        if (expectingBlockedHttp && msg.text().includes('status of 403')) return;
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    // Quick onboarding with one coworker
    await page.goto(baseUrl);
    await page.getByPlaceholder('e.g. Alex Rivera').fill('Alex Admin');
    await page.getByPlaceholder('alex@company.com').fill('alex@acme.test');
    await page.getByPlaceholder('Choose a login password').fill('admin-secret-123');
    await page.getByRole('button', { name: /Next: Choose AI Model/i }).click();
    await page.getByRole('button', { name: 'Skip for now' }).click();
    await page.getByRole('button', { name: /Set Up Manually/i }).click();
    await page.getByPlaceholder('e.g. Operations Assistant').fill('Deal Analyst');
    await page.getByRole('button', { name: /Enter Workspace/i }).click();
    await expect(page.getByRole('heading', { name: 'Deal Analyst' })).toBeVisible();

    // 1. Wave 5: 4-Level Visibility Modal (named people + live example preview + Read only cannot reply)
    await page.getByRole('button', { name: 'Visibility' }).click();
    const visModal = page.getByRole('dialog', { name: 'Visibility settings' });
    await expect(visModal).toBeVisible();
    await expect(visModal.getByText('Private (Off)')).toBeVisible();
    await expect(visModal.getByText('Status only')).toBeVisible();
    await expect(visModal.getByText('Read only (cannot reply)')).toBeVisible();
    await expect(visModal.getByText('Read & reply')).toBeVisible();
    await expect(visModal.getByText('Example — What they see')).toBeVisible();
    await expect(visModal.getByText('Alex Admin')).toBeVisible();
    await visModal.getByRole('button', { name: /Read only \(cannot reply\)/i }).click();
    await expect(visModal.getByText(/reply box is disabled/i)).toBeVisible();
    await visModal.getByRole('button', { name: 'Save Visibility' }).click();
    await expect(visModal).toHaveCount(0);

    // Watchtower & Tasks views render cleanly
    await page.locator('.nav-item', { hasText: 'Watchtower' }).click();
    await expect(page.getByRole('heading', { name: 'Watchtower' })).toBeVisible();
    await page.locator('.nav-item', { hasText: 'Tasks' }).click();
    await expect(page.getByRole('heading', { name: 'Tasks' })).toBeVisible();

    // 2. Wave 6: Computer 2.0 Files tab + interactive Takeover
    await page.locator('.sidebar .coworker-select-btn', { hasText: 'Deal Analyst' }).click();
    await page.locator('.composer-input').fill('write note Northstar Bio Q4 Pricing');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(page.locator('.message-feed')).toContainText('Northstar Bio Q4 Pricing');

    await page.getByRole('button', { name: 'Show Computer' }).click();
    await expect(page.locator('.computer-pane')).toBeVisible();
    await page.getByRole('button', { name: 'Files', exact: true }).click();
    await expect(page.locator('.computer-pane')).toContainText('notes/latest.md');
    await page.locator('.computer-pane').getByRole('button', { name: /notes\/latest\.md/i }).click();
    await expect(page.locator('.computer-pane')).toContainText('Northstar Bio Q4 Pricing');
    await page.getByRole('button', { name: 'Screen', exact: true }).click();
    await page.getByRole('button', { name: 'Take Over Screen' }).click();
    await expect(page.getByRole('button', { name: 'Hand Back Control' })).toBeVisible();
    await page.getByRole('button', { name: 'Hand Back Control' }).click();
    await page.getByRole('button', { name: 'Hide Computer', exact: true }).click();

    // Create a First-Class Artifact via authenticated session API & verify Artifacts view + zero-exfil iframe
    const createdArtifact = await page.evaluate(async () => {
      const stateRes = await fetch('/api/v1/orgs/default/state');
      const state = (await stateRes.json()) as { channels: Array<{ id: string }>; bots: Array<{ id: string }> };
      const res = await fetch('/api/v1/orgs/default/artifacts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channelId: state.channels[0]!.id,
          botId: state.bots[0]!.id,
          title: 'Q4 Deal Desk Memo',
          kind: 'document',
          content: '# Q4 Deal Memo\n\nNorthstar Bio 24-month commitment approved at 12% discount.',
        }),
      });
      return res.status;
    });
    expect(createdArtifact).toBe(201);

    await page.locator('.nav-item', { hasText: 'Artifacts' }).click();
    await expect(page.getByRole('heading', { name: 'Artifacts' })).toBeVisible();
    await expect(page.getByText('Q4 Deal Desk Memo').first()).toBeVisible();
    await expect(page.locator('iframe[sandbox="allow-scripts"]').first()).toBeVisible();

    // Verify + New Artifact modal (.modal-sheet) renders & publishes cleanly from the UI
    await page.getByRole('button', { name: '+ New Artifact' }).click();
    const artModal = page.locator('.modal-sheet');
    await expect(artModal.getByRole('heading', { name: 'New Artifact' })).toBeVisible();
    await artModal.getByPlaceholder('e.g. Q4 Enterprise Pricing Memo').fill('UI Published Brief');
    await artModal.locator('textarea').fill('# UI Brief\n\nVerified modal-sheet rendering.');
    await artModal.getByRole('button', { name: 'Publish Artifact' }).click();
    await expect(page.locator('.modal-sheet')).toHaveCount(0);
    await expect(page.getByText('UI Published Brief').first()).toBeVisible();

    // 3. Wave 7: Skills Registry, External AG-UI SSRF Preflight, and Zero-Exposure Browser Login Vault
    await page.locator('.nav-item', { hasText: 'Apps & AI Models' }).click();
    await expect(page.getByRole('heading', { name: 'Skills Registry (SKILL.md)' })).toBeVisible();

    // 3a. Create a Skill
    await page.getByRole('button', { name: '+ New Skill' }).click();
    const skillModal = page.getByRole('dialog', { name: 'New Skill' });
    await skillModal.getByPlaceholder('e.g. Deal Risk Checklist').fill('Deal Risk Checklist');
    await skillModal.getByPlaceholder('deal-risk').fill('deal-risk');
    await skillModal.getByPlaceholder('What this skill guides the coworker to do').fill('Audit multi-year discount terms');
    await skillModal.locator('textarea').fill('1. Check ARR floor\n2. Flag liability caps');
    await skillModal.getByRole('button', { name: 'Save Skill' }).click();
    await expect(page.locator('tr', { hasText: '/deal-risk' })).toBeVisible();

    // 3b. External AG-UI SSRF preflight blocks cloud IMDS in live UI
    await page.getByRole('button', { name: '+ Register External Agent' }).click();
    const remoteModal = page.getByRole('dialog', { name: 'Register External AG-UI Agent' });
    await remoteModal.getByPlaceholder('https://agents.internal.acme.com/agui').fill('http://169.254.169.254/latest/meta-data/');
    expectingBlockedHttp = true;
    await remoteModal.getByRole('button', { name: 'Test SSRF' }).click();
    await expect(remoteModal.getByText(/Blocked:.*REMOTE_AGUI_SSRF_BLOCKED/i)).toBeVisible();
    expectingBlockedHttp = false;
    await remoteModal.getByRole('button', { name: 'Cancel' }).click();

    // 3c. Zero-Exposure Browser Login Vault stores password encrypted & never renders plaintext in DOM
    const SECRET_PWD = 'E2E-ZeroExposure-Pwd-7741!';
    await page.getByRole('button', { name: '+ Add Website Login' }).click();
    const loginModal = page.getByRole('dialog', { name: 'Add Website Login' });
    await loginModal.getByPlaceholder('e.g. Acme Billing Portal').fill('Acme Billing Portal');
    await loginModal.getByPlaceholder('billing.acme.internal').fill('billing.acme.internal');
    await loginModal.getByPlaceholder('ops@acme.com').fill('finance@acme.test');
    await loginModal.locator('input[type="password"]').fill(SECRET_PWD);
    await loginModal.getByRole('button', { name: 'Store in KMS Vault' }).click();
    const loginRow = page.locator('tr', { hasText: 'Acme Billing Portal' });
    await expect(loginRow).toBeVisible();
    await expect(loginRow.getByText('KMS Encrypted')).toBeVisible();
    await expect(page.locator('body')).not.toContainText(SECRET_PWD);

    // 3d. Chat Composer `/skill` slash-command picker inserts `/deal-risk `
    await page.locator('.sidebar .coworker-select-btn', { hasText: 'Deal Analyst' }).click();
    const composer = page.locator('.composer-input');
    await composer.fill('/');
    const skillPicker = page.getByRole('listbox', { name: 'Skills' });
    await expect(skillPicker).toBeVisible();
    await skillPicker.getByRole('option', { name: /\/deal-risk/i }).click();
    await expect(composer).toHaveValue('/deal-risk ');
    await composer.fill('/deal-risk write note Reviewed terms');
    await page.getByRole('button', { name: 'Send' }).click();
    await expect(page.locator('.message-feed')).toContainText('Reviewed terms');

    // 3e. Conditional Routine (`Only if` + Notify Only mode)
    await page.locator('.nav-item', { hasText: 'Automations' }).click();
    await page.getByRole('button', { name: '+ New Automation' }).click();
    const routineModal = page.locator('.modal-sheet');
    await routineModal.getByPlaceholder('e.g. Morning Pipeline Summary').fill('Critical Alert Watch');
    await routineModal.locator('label', { hasText: 'Execution Mode' }).locator('select').selectOption('notify_only');
    await routineModal.getByPlaceholder('e.g. severity or *').fill('severity');
    await routineModal.getByPlaceholder('e.g. critical').fill('critical');
    await routineModal.getByPlaceholder('e.g. Summarize open deals and flag any blockers').fill('Summarize critical alerts');
    await routineModal.getByRole('button', { name: 'Create Automation' }).click();
    const condRow = page.locator('tr', { hasText: 'Critical Alert Watch' });
    await expect(condRow).toBeVisible();
    await expect(condRow).toContainText(/Notify Only|Only if/i);

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
