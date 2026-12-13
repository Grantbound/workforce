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
  workspace_delete: {
    title: 'Delete a file',
    shortLabel: 'Delete Files',
    category: 'Files',
    description: 'Remove a file from the coworker workspace.',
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
  connector_invoke: {
    title: 'Use a connected app',
    shortLabel: 'Use Connected App',
    category: 'Apps & Integrations',
    description: 'Perform an action in a connected app or MCP server.',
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
