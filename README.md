# ISI MCP OAuth Demo Inspector

A local demo of OAuth against the two ISI Markets MCP endpoints, then an inspector for the connected server.

One process. The only dependency is `@modelcontextprotocol/sdk`. There is no build step when you run it from source.

## Run from source

Node.js 22.19 or newer.

```sh
npm install
node server.mjs
```

Open http://127.0.0.1:6274. Global is selected every time. The redirect URI is `http://127.0.0.1:6274/oauth/callback`. Allowlist that exact value on both authorization servers.

Arguments are ignored. The program reads no environment variables.

## Install with winget

After the package is accepted into the Windows Package Manager community repository:

```powershell
winget install ISIMarkets.MCPOAuthDemo
```

The installed command is `ISI-MCP-OAuth-Demo`. It listens on http://127.0.0.1:6274.

Windows may warn that the signature is not trusted. The binary is a Node runtime with this demo embedded in it.
