export interface FriendlyCapabilityMeta {
  title: string;
  shortLabel: string;
  category: string;
  description: string;
}

const CAPABILITY_META: Record<string, FriendlyCapabilityMeta> = {
  workforce_create_bot: {
    title: 'Create a new coworker',
    shortLabel: 'Create Coworker',
    category: 'Workspace',
    description: 'Add a new AI coworker to your workspace with its own private sandbox.',
  },
  workforce_create_channel: {
    title: 'Create a team channel',
    shortLabel: 'Create Channel',
    category: 'Workspace',
    description: 'Create a shared channel where teammates and coworkers collaborate.',
  },
  workforce_create_routine: {
    title: 'Create a scheduled automation',
    shortLabel: 'Create Automation',
    category: 'Automations',
    description: 'Schedule a recurring task for a coworker to run automatically.',
  },
  workforce_register_mcp: {
    title: 'Connect an MCP server',
    shortLabel: 'Connect MCP Server',
    category: 'Apps & Integrations',
    description: 'Register an external MCP tool server for coworkers to use.',
  },
  workforce_add_user: {
    title: 'Add a team member',
    shortLabel: 'Add Team Member',
    category: 'Team',
    description: 'Create a new user account in this workspace.',
  },
  workspace_list: {
    title: 'List workspace files',
    shortLabel: 'List Files',
    category: 'Files',
    description: 'Browse directory listings inside the coworker workspace.',
  },
  workspace_grep: {
    title: 'Search workspace files',
    shortLabel: 'Search Files',
    category: 'Files',
    description: 'Search text or patterns across files inside the coworker workspace.',
  },
  workspace_read: {
    title: 'Read a workspace file',
    shortLabel: 'Read Files',
    category: 'Files',
    description: 'Read files stored inside the coworker workspace.',
  },
  workspace_write: {
    title: 'Save or update a file',
    shortLabel: 'Write Files',
    category: 'Files',
    description: 'Create or modify a file inside the coworker workspace.',
  },
  workspace_edit: {
    title: 'Edit a section of a file',
    shortLabel: 'Edit Files',
    category: 'Files',
    description: 'Apply a targeted, reversible text patch inside a workspace file.',
  },
  workspace_delete: {
    title: 'Delete a file',
    shortLabel: 'Delete Files',
    category: 'Files',
    description: 'Remove a file from the coworker workspace.',
  },
  external_inbox_read: {
    title: 'Read external emails or messages',
    shortLabel: 'Read External Inbox',
    category: 'Email',
    description: 'Read incoming external emails or messages (automatically arms the external-input safety guardrail).',
  },
  mail_send: {
    title: 'Send an email',
    shortLabel: 'Send Email',
    category: 'Email',
    description: 'Send an email on your behalf.',
  },
  computer_navigate: {
    title: 'Open a web page',
    shortLabel: 'Browse Web',
    category: 'Browser',
    description: 'Navigate the coworker browser to a web address.',
  },
  computer_shell: {
    title: 'Run a terminal command',
    shortLabel: 'Run Commands',
    category: 'Terminal',
    description: 'Execute a command inside the coworker computer.',
  },
  computer_request_human: {
    title: 'Request human screen takeover',
    shortLabel: 'Request Screen Takeover',
    category: 'Browser',
    description: 'Pause and ask a human teammate to take over the computer screen (for MFA, SSO, or verification).',
  },
  connector_search_tools: {
    title: 'Search connected app tools',
    shortLabel: 'Search App Tools',
    category: 'Apps & Integrations',
    description: 'Discover available tools across connected company apps and MCP servers.',
  },
  connector_invoke: {
    title: 'Use a connected app',
    shortLabel: 'Use Connected App',
    category: 'Apps & Integrations',
    description: 'Perform an action in a connected app or MCP server.',
  },
  bot_handoff: {
    title: 'Hand off task to another coworker',
    shortLabel: 'Coworker Handoff',
    category: 'Collaboration',
    description: 'Delegate a scoped subtask to another coworker in the same channel.',
  },
  human_ask: {
    title: 'Ask a human for clarification',
    shortLabel: 'Ask Human',
    category: 'Collaboration',
    description: 'Pause and post a question for a teammate before continuing.',
  },
  propose_memory: {
    title: 'Propose saved knowledge',
    shortLabel: 'Save Knowledge',
    category: 'Memory',
    description: 'Propose a note or fact for human review before saving to long-term coworker memory.',
  },
  task_create: {
    title: 'Create a tracked task & plan',
    shortLabel: 'Create Task',
    category: 'Tasks',
    description: 'Draft a structured multi-step task plan for review and tracking.',
  },
  task_step_update: {
    title: 'Update task step progress',
    shortLabel: 'Update Task Step',
    category: 'Tasks',
    description: 'Mark checklist steps in progress or complete as work proceeds.',
  },
  subagent_run: {
    title: 'Run parallel subagent helpers',
    shortLabel: 'Parallel Subagents',
    category: 'Tasks',
    description: 'Spawn bounded parallel helpers with attenuated, non-redelegable Grantbound grants (max depth 0).',
  },
  artifact_create: {
    title: 'Publish an artifact',
    shortLabel: 'Create Artifact',
    category: 'Artifacts',
    description: 'Publish a versioned document, slide deck, spreadsheet, dashboard, or diagram.',
  },
  artifact_update: {
    title: 'Update an artifact version',
    shortLabel: 'Update Artifact',
    category: 'Artifacts',
    description: 'Publish a new immutable version of an existing artifact.',
  },
  artifact_export: {
    title: 'Export an artifact',
    shortLabel: 'Export Artifact',
    category: 'Artifacts',
    description: 'Export an artifact into an offline downloadable format (.md, .html, .csv, .xls, .doc, .json).',
  },
  skill_propose: {
    title: 'Propose a reusable skill',
    shortLabel: 'Propose Skill',
    category: 'Skills',
    description: 'Propose a SKILL.md instruction bundle into human review before it becomes active.',
  },
  vault_browser_fill: {
    title: 'Zero-exposure browser login fill',
    shortLabel: 'Auto-Fill Vault Login',
    category: 'Browser',
    description: 'Inject a KMS-vaulted website password into a matching hostname without exposing it to the model or logs.',
  },
  workforce_manage: {
    title: 'Manage Grantbound Workforce',
    shortLabel: 'Manage Grantbound',
    category: 'Workspace Admin',
    description:
      'Allow this coworker to inspect and manage users, roles, teams, coworkers, channels, routines, apps, and bridges (strictly bounded by the messaging user role; high-risk changes require approval).',
  },
  workforce_admin_read: {
    title: 'Inspect Grantbound workspace',
    shortLabel: 'Inspect Workspace',
    category: 'Workspace Admin',
    description: 'List users, teams, coworkers, channels, routines, apps, or bridges scoped to the messaging user.',
  },
  workforce_admin_routine: {
    title: 'Routine Grantbound management',
    shortLabel: 'Routine Admin',
    category: 'Workspace Admin',
    description:
      'Perform routine workspace updates (add members, create/edit teams, channels, routines, shares, connectors) when authorized; escalates to approval under Priority-50.',
  },
  workforce_admin_high_risk: {
    title: 'High-risk Grantbound security change',
    shortLabel: 'High-Risk Admin',
    category: 'Workspace Admin',
    description:
      'Modify roles, deactivate users, revoke sessions, edit coworker/channel security policies, or delete resources (always requires 1-click human approval).',
  },
};

export function getCapabilityMeta(capability: string): FriendlyCapabilityMeta {
  return (
    CAPABILITY_META[capability] ?? {
      title: capability.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
      shortLabel: capability.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
      category: 'General',
      description: 'Perform a workspace action.',
    }
  );
}

const ROLE_PRIORITY = ['owner', 'admin', 'security_admin', 'auditor', 'team_admin', 'viewer', 'member'] as const;
const ROLE_LABELS: Record<string, string> = {
  owner: 'Owner',
  admin: 'Admin',
  security_admin: 'Security Admin',
  auditor: 'Auditor',
  team_admin: 'Team Admin',
  member: 'Member',
  viewer: 'Viewer',
};

export function getPrimaryRole(roles: readonly string[] | undefined): string {
  if (!roles || roles.length === 0) return 'member';
  return ROLE_PRIORITY.find((r) => roles.includes(r)) ?? roles[0] ?? 'member';
}

export function formatRoleLabel(roles: readonly string[] | undefined): string {
  const primary = getPrimaryRole(roles);
  return ROLE_LABELS[primary] ?? primary.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatWebAccess(mode: string): string {
  switch (mode) {
    case 'allowlist_only':
      return 'Allowed websites only';
    case 'internal_only':
      return 'Internal network only';
    case 'deny_all':
      return 'No internet access';
    default:
      return mode.replace(/_/g, ' ');
  }
}

export function formatInitiator(kind: string): string {
  switch (kind) {
    case 'person':
      return 'Team Member';
    case 'routine':
      return 'Automation';
    case 'webhook':
      return 'Webhook';
    case 'handoff':
      return 'Coworker Handoff';
    default:
      return kind;
  }
}

export function formatDecision(decision: string): string {
  switch (decision) {
    case 'allowed':
    case 'executed':
      return 'Allowed';
    case 'denied':
      return 'Blocked';
    case 'pending_approval':
      return 'Waiting for Approval';
    case 'approved':
      return 'Approved';
    case 'killed':
      return 'Paused';
    case 'reversed':
      return 'Undone';
    default:
      return decision.replace(/_/g, ' ');
  }
}

export function formatPolicyMode(mode: string): { label: string; pillClass: string } {
  switch (mode) {
    case 'allow':
      return { label: 'Allowed', pillClass: 'pill-green' };
    case 'prepare_confirm':
      return { label: 'Requires Approval', pillClass: 'pill-amber' };
    case 'guardrail_escalated':
      return { label: 'Extra Review', pillClass: 'pill-blue' };
    case 'denied':
      return { label: 'Not Allowed', pillClass: 'pill-red' };
    default:
      return { label: mode, pillClass: 'pill-slate' };
  }
}

export function formatModelLocation(provider: string, sovereignVpcOnly: boolean): { label: string; pillClass: string } {
  if (provider === 'ollama' || provider === 'mlx' || provider === 'local-sim') {
    return { label: 'Runs Locally', pillClass: 'pill-green' };
  }
  if (sovereignVpcOnly || provider === 'bedrock' || provider === 'vertex') {
    return { label: 'Private Cloud', pillClass: 'pill-green' };
  }
  return { label: 'Cloud API', pillClass: 'pill-blue' };
}

export function formatSecretLabel(name: string, allowTargets: string[]): { title: string; scope: string } {
  const target = allowTargets[0] ?? '';
  if (name.startsWith('MODEL_KEY_')) {
    const providerHint = name.replace(/^MODEL_KEY_/, '').split('_')[0] ?? 'AI Model';
    const pretty = providerHint.charAt(0) + providerHint.slice(1).toLowerCase();
    return {
      title: `${pretty} API Key`,
      scope: target ? `Used only by ${target.replace(/^model:/, 'AI model ')}` : 'AI model provider',
    };
  }
  if (name.startsWith('MCP_KEY_')) {
    const serverHint = name.replace(/^MCP_KEY_/, '').replace(/_/g, ' ').toLowerCase();
    return {
      title: `MCP Key (${serverHint})`,
      scope: target ? `Used only by ${target}` : 'MCP server',
    };
  }
  if (name.startsWith('BRIDGE_SLACK_')) {
    const kind = name.includes('_SIGNING_')
      ? 'Slack Signing Secret'
      : name.includes('_APP_')
        ? 'Slack Socket Mode App Token'
        : 'Slack Bot Token';
    return {
      title: kind,
      scope: target ? `Used only by Slack bridge (${target.replace(/^bridge:/, '')})` : 'Slack messaging bridge',
    };
  }
  if (name.startsWith('BRIDGE_TEAMS_')) {
    const kind = name.includes('_SIGNING_') ? 'Teams Webhook Secret' : 'Microsoft Teams Bot Secret';
    return {
      title: kind,
      scope: target ? `Used only by Teams bridge (${target.replace(/^bridge:/, '')})` : 'Microsoft Teams bridge',
    };
  }
  return {
    title: name.replace(/_/g, ' '),
    scope: allowTargets.length > 0 ? `Restricted to ${allowTargets.join(', ')}` : 'Workspace secret',
  };
}

const FIELD_LABELS: Record<string, string> = {
  name: 'Name',
  rolePrompt: 'Instructions',
  egressPolicy: 'Web Access',
  egressAllowlist: 'Allowed Websites',
  dailyBudgetUsd: 'Daily Budget',
  kind: 'Type',
  channelId: 'Channel',
  botId: 'Coworker',
  intervalMinutes: 'Schedule',
  prompt: 'Task',
  maxDailyUsd: 'Daily Budget',
  id: 'Server ID',
  url: 'Server URL',
  displayName: 'Full Name',
  email: 'Email',
  role: 'Role',
  relPath: 'File',
  content: 'Content',
  to: 'Recipient',
  subject: 'Subject',
  body: 'Message',
  command: 'Command',
  connectorId: 'App',
  toolName: 'Action',
};

export function formatApprovalTitle(capability: string, input: Record<string, unknown>): string {
  const meta = getCapabilityMeta(capability);
  if (capability === 'workforce_create_bot' && typeof input.name === 'string') {
    return `Create coworker "${input.name}"`;
  }
  if (capability === 'workforce_create_channel' && typeof input.name === 'string') {
    return `Create channel "${input.name}"`;
  }
  if (capability === 'workforce_create_routine' && typeof input.name === 'string') {
    return `Create automation "${input.name}"`;
  }
  if (capability === 'workforce_register_mcp' && typeof input.name === 'string') {
    return `Connect MCP server "${input.name}"`;
  }
  if (capability === 'workforce_add_user' && typeof input.displayName === 'string') {
    return `Add team member "${input.displayName}"`;
  }
  if (capability === 'mail_send' && typeof input.to === 'string') {
    return `Send email to ${input.to}`;
  }
  if (capability === 'connector_invoke' && typeof input.connectorId === 'string') {
    const tool = typeof input.toolName === 'string' ? ` (${input.toolName.replace(/_/g, ' ')})` : '';
    return `Use ${input.connectorId}${tool}`;
  }
  if (capability === 'workspace_write' && typeof input.relPath === 'string') {
    return `Save file "${input.relPath}"`;
  }
  if (capability === 'workspace_delete' && typeof input.relPath === 'string') {
    return `Delete file "${input.relPath}"`;
  }
  if (capability === 'computer_shell' && typeof input.command === 'string') {
    return `Run command: ${input.command}`;
  }
  if (
    (capability === 'workforce_admin_routine' || capability === 'workforce_admin_high_risk') &&
    typeof input.action === 'string'
  ) {
    const label = input.action.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
    const p = input.params && typeof input.params === 'object' ? (input.params as Record<string, unknown>) : {};
    const target =
      typeof p.email === 'string'
        ? p.email
        : typeof p.name === 'string'
          ? p.name
          : typeof p.displayName === 'string'
            ? p.displayName
            : typeof p.botId === 'string'
              ? p.botId
              : typeof p.channelId === 'string'
                ? p.channelId
                : typeof p.userId === 'string'
                  ? p.userId
                  : '';
    return target ? `Grantbound Admin: ${label} (${target})` : `Grantbound Admin: ${label}`;
  }
  return meta.title;
}

export function formatApprovalFields(input: Record<string, unknown>): Array<{ label: string; value: string }> {
  const flat: Record<string, unknown> =
    input.payload && typeof input.payload === 'object'
      ? {
          connectorId: input.connectorId,
          toolName: input.toolName,
          ...(input.payload as Record<string, unknown>),
        }
      : input.params && typeof input.params === 'object'
        ? {
            action: input.action,
            ...(input.params as Record<string, unknown>),
          }
        : input;

  const rows: Array<{ label: string; value: string }> = [];
  for (const [key, raw] of Object.entries(flat)) {
    if (raw === undefined || raw === null || raw === '') continue;
    const label =
      FIELD_LABELS[key] ??
      key
        .replace(/([A-Z])/g, ' $1')
        .replace(/[_-]+/g, ' ')
        .replace(/^\w/, (c) => c.toUpperCase());

    let value: string;
    if (key === 'egressPolicy' && typeof raw === 'string') {
      value = formatWebAccess(raw);
    } else if ((key === 'dailyBudgetUsd' || key === 'maxDailyUsd') && typeof raw === 'number') {
      value = `$${raw.toFixed(2)} / day`;
    } else if (key === 'intervalMinutes' && typeof raw === 'number') {
      value = raw >= 60 && raw % 60 === 0 ? `Every ${raw / 60} hour(s)` : `Every ${raw} minute(s)`;
    } else if (key === 'kind' && typeof raw === 'string') {
      value = raw === 'group_multi_bot' ? 'Team Channel' : raw === 'direct' ? 'Direct Chat' : raw;
    } else if (Array.isArray(raw)) {
      if (raw.length === 0) continue;
      value = raw.map((item) => (typeof item === 'object' ? JSON.stringify(item) : String(item))).join(', ');
    } else if (typeof raw === 'object') {
      value = JSON.stringify(raw);
    } else {
      value = String(raw);
    }
    rows.push({ label, value });
  }
  return rows;
}

export function cleanDirectChannelName(name: string): string {
  return name.replace(/\s*\(Direct\)$/i, '');
}

export function formatNetworkEventKind(kind: string): { label: string; blocked: boolean } {
  switch (kind) {
    case 'egress_blocked':
      return { label: 'Blocked Website', blocked: true };
    case 'egress_allowed':
    case 'navigate':
      return { label: 'Visited Website', blocked: false };
    case 'shell':
      return { label: 'Terminal Command', blocked: false };
    case 'control_taken':
      return { label: 'You Took Control', blocked: false };
    case 'control_released':
      return { label: 'Handed Back Control', blocked: false };
    default:
      return { label: kind.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()), blocked: kind.includes('block') };
  }
}
