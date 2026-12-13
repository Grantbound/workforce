# Single-Node Setup Guide: 16GB Mac mini M4 + Ollama / MLX + Tailscale

Grantbound Workforce scales down cleanly to a **single 16GB Mac mini M4** (or any Linux mini-PC) with **zero cloud accounts, zero telemetry, and ~350 MB RAM** for the Control Plane + embedded `node:sqlite`.

## 1. Prerequisites

- macOS 15+ (Apple Silicon) or Ubuntu 24.04+
- Node.js `>= 22.5` (`brew install node@22`)
- Optional local LLM runtime: **Ollama** (`brew install ollama`) or **Apple Silicon MLX** (`mlx_lm.server`)
- Optional private remote access: **Tailscale** (`brew install --cask tailscale`)

## 2. Build & Start Locally

```bash
git clone https://github.com/Grantbound/workforce.git
cd workforce
npm install
npm run build
```

Start with local Ollama (100% offline inference):

```bash
ollama pull qwen2.5:14b
OLLAMA_BASE_URL=http://127.0.0.1:11434/v1 \
OLLAMA_MODEL=qwen2.5:14b \
GRANTBOUND_DATA_DIR=~/.grantbound-workforce \
npm start
```

Or with Apple Silicon MLX:

```bash
MLX_BASE_URL=http://127.0.0.1:8080/v1 \
MLX_MODEL=mlx-community/Qwen2.5-14B-Instruct-4bit \
npm start
```

## 3. Run as an Always-On Daemon (`launchd` / `systemd`)

Generate a macOS `launchd` plist:

```bash
node packages/control-plane/dist/src/cli.js daemon print-plist > ~/Library/LaunchAgents/com.grantbound.workforce.plist
launchctl load -w ~/Library/LaunchAgents/com.grantbound.workforce.plist
```

Or on Linux (`systemd`):

```bash
node packages/control-plane/dist/src/cli.js daemon print-systemd | sudo tee /etc/systemd/system/grantbound-workforce.service
sudo systemctl enable --now grantbound-workforce
```

## 4. Private Access Over Tailscale (Fail-Closed Boot Verified)

Bind strictly to loopback (`HOST=127.0.0.1`) and expose privately to your Tailnet:

```bash
tailscale serve --bg http://127.0.0.1:4110
```

`EnterpriseIdentityManager.assertSafeAuthBoot()` explicitly permits `127.0.0.1`, `.local`, and `.ts.net` private hosts in single-user mode while failing closed on any public internet URL without OIDC/SAML SSO configured.

## 5. First-Run Setup, Slack Behind Your Firewall & MCP

Open **`http://127.0.0.1:4110`** (or your Tailscale URL) to complete the clean **First-Run Setup Wizard**:
- Create your Admin account (persisted locally in `~/.grantbound-workforce`).
- Pick your local **Ollama** or **Apple Silicon MLX** model (auto-detected automatically), or connect OpenAI / Anthropic / Google Gemini / Bedrock / Vertex.
- Launch **Setup Architect** to build coworkers & team channels through chat approval cards, or configure manually.

**Message coworkers from Slack without opening firewall ports:**
Go to **Apps & AI Models → Messaging Channels → + Add to Slack / Teams** and choose **Slack · Socket Mode**. Grantbound Workforce opens an outbound Node 22 native `WebSocket` directly to Slack — no public HTTPS URL or router port forwarding required.

**Connect Claude Desktop / Cursor via MCP:**
Point your MCP client at `npm run mcp` (stdio) or `POST http://127.0.0.1:4110/mcp` (JSON-RPC 2.0) to manage coworkers, channels, approvals, and apps directly from your IDE.

## 6. Encrypted Backups & Portable `.gb-bot.yaml`

Download an AES-256-GCM encrypted backup straight from **Settings → Workspace & Security → Download Encrypted Backup**, or create one from the CLI (suitable for external SSD, NAS, S3, or Backblaze B2):

```bash
GRANTBOUND_BACKUP_KEY="your-strong-passphrase" \
node packages/control-plane/dist/src/cli.js backup ~/Backups/workforce-$(date +%F).enc.json
```

Restore onto a new machine:

```bash
GRANTBOUND_BACKUP_KEY="your-strong-passphrase" \
node packages/control-plane/dist/src/cli.js restore ~/Backups/workforce-2026-12-13.enc.json
```
