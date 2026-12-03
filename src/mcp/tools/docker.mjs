import { z } from 'zod';

import { hostArgWith } from './host-arg.mjs';
import { redactContainerDetails } from '../../util/redact.mjs';

const hostArg = hostArgWith('Docker must be enabled for this host.');

// Docker inspection is session-based: a docker SSH session is opened for the
// host, then container operations reference containers by id within it.
//
// Only inspect/logs/stats live here. Listing and start/stop/restart/pause are
// offered by Termix's own MCP server (Operations Center, docker__* tools),
// which Termix maintains and runs through its approval rules, so this server
// no longer duplicates them.
export function dockerTools() {
  return [
    {
      name: 'docker_container_info',
      title: 'Inspect a container',
      description:
        'Get details, logs, or stats for one Docker container on a host. mode selects which: '
        + '"details" (inspect), "logs" (recent output), or "stats" (resource usage). Secret-looking '
        + 'environment variables and labels are redacted from "details"; read them on the host if '
        + 'you genuinely need a value.',
      mutating: false,
      hostArg: 'host',
      inputSchema: {
        host: hostArg,
        containerId: z.string().describe('Container id or name'),
        mode: z.enum(['details', 'logs', 'stats']).default('details'),
        tail: z.number().int().positive().max(2000).default(200).describe('Log lines when mode is logs'),
      },
      handler: (args, ctx) => ctx.sessions.withDockerSession(ctx.host, async (s) => {
        const base = `/plugin-api/docker/containers/${s.sessionId}/${encodeURIComponent(args.containerId)}`;
        if (args.mode === 'logs') return ctx.client.get(`${base}/logs`, { tail: args.tail, timestamps: true });
        if (args.mode === 'stats') return ctx.client.get(`${base}/stats`);
        // Inspect is the one mode that returns the container's environment.
        return redactContainerDetails(await ctx.client.get(base));
      }),
    },
  ];
}
