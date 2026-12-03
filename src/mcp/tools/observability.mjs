import { z } from 'zod';
import { scrubValue } from '../../util/redact.mjs';

// Termix's own records: its audit log, terminal session logs, activity feed,
// and alerts. Useful for verifying what the MCP (or anyone) did, and for
// cross-checking this server's local audit against Termix's.
export function observabilityTools() {
  return [
    {
      name: 'audit_logs',
      title: 'Query Termix audit logs',
      description:
        'Query Termix\'s own audit log, filterable by user, action, resource type, success, and date range. '
        + 'This is Termix\'s server-side record, separate from this MCP server\'s local audit file.',
      mutating: false,
      hostArg: null,
      inputSchema: {
        page: z.number().int().positive().default(1),
        limit: z.number().int().positive().max(500).default(50),
        userId: z.string().optional(),
        action: z.string().optional(),
        resourceType: z.string().optional(),
        success: z.boolean().optional(),
        startDate: z.string().optional().describe('ISO date lower bound'),
        endDate: z.string().optional().describe('ISO date upper bound'),
      },
      handler: async (args, ctx) => {
        try {
          return await ctx.client.get('/audit-logs', {
            page: args.page,
            limit: args.limit,
            userId: args.userId,
            action: args.action,
            resourceType: args.resourceType,
            success: args.success,
            startDate: args.startDate,
            endDate: args.endDate,
          });
        } catch (error) {
          // Termix's audit endpoint is admin-only. A raw upstream 403 reads as
          // a transient failure worth retrying; it is a permanent property of
          // the API key, so say that once and name the remedy.
          if (error?.status === 403) {
            throw new Error(
              'Termix\'s audit log requires an admin API key, and the key this server uses '
              + 'belongs to a non-admin account, so this tool cannot succeed as deployed. '
              + 'Retrying will not help. This server\'s own audit file is unaffected and records '
              + 'every call it made, including refusals.',
            );
          }
          throw error;
        }
      },
    },
    {
      name: 'session_logs',
      title: 'Terminal session recordings',
      description:
        'List terminal session recordings (the Session Recording plugin), or fetch one recording\'s '
        + 'metadata or full content by id. scope "all" lists everyone\'s and needs the '
        + 'session-recording.audit permission. Content is scrubbed of secret-looking values.',
      mutating: false,
      hostArg: null,
      inputSchema: {
        id: z.number().int().positive().optional().describe('Recording id'),
        content: z.boolean().default(false).describe('With an id, return the full content instead of metadata'),
        scope: z.enum(['mine', 'all']).default('mine').describe('Without an id: whose recordings to list'),
      },
      handler: async (args, ctx) => {
        const base = '/plugin-api/session-recording';
        if (args.id === undefined) return ctx.client.get(`${base}/`, { scope: args.scope });
        // A number by schema, and ENCODED anyway: the handler is also reached
        // without the schema in front of it, and an interpolated "../" or "?"
        // once put every Termix endpoint behind this read-only tool.
        const id = encodeURIComponent(String(args.id));
        if (!args.content) return ctx.client.get(`${base}/${id}`);
        // A terminal transcript contains whatever was typed at a sudo, mysql or
        // ssh prompt. Scrubbed before it reaches the model, because this is the
        // one tool that hands raw keystrokes back. Every read is also audited
        // by Termix itself.
        const log = await ctx.client.get(`${base}/${id}/content`, { purpose: 'view' });
        if (typeof log === 'string') return scrubValue(log);
        if (log && typeof log.content === 'string') {
          return { ...log, content: scrubValue(log.content), scrubbed: true };
        }
        return scrubValue(JSON.stringify(log));
      },
    },
    {
      name: 'recent_activity',
      title: 'Recent activity',
      description: 'Get Termix\'s recent activity feed. Empty when no plugin records recent activity.',
      mutating: false,
      hostArg: null,
      inputSchema: { limit: z.number().int().positive().max(200).default(50) },
      handler: (args, ctx) => ctx.client.get('/dashboard/activity/recent', { limit: args.limit }),
    },
    {
      name: 'alerts',
      title: 'List alerts',
      description:
        'List your Termix alerts (the Alerts plugin), newest first, with the unread count. Filter by '
        + 'unread, severity or source. Read-only; use alert_action to mark read or delete.',
      mutating: false,
      hostArg: null,
      inputSchema: {
        unread: z.boolean().optional().describe('Only unread alerts'),
        severity: z.enum(['info', 'success', 'warning', 'critical']).optional(),
        source: z.string().optional(),
        limit: z.number().int().positive().max(500).default(50),
        before: z.number().int().positive().optional().describe('Only alerts with a lower id, for paging'),
      },
      handler: (args, ctx) => ctx.client.get('/plugin-api/alerts/items', {
        unread: args.unread,
        severity: args.severity,
        source: args.source,
        limit: args.limit,
        before: args.before,
      }),
    },
    {
      // Split from `alerts` rather than folded in as a mode: a tool that
      // sometimes mutates would be recorded as mutating:false in the audit log,
      // making the record lie about what happened.
      name: 'alert_action',
      title: 'Mark or delete alerts',
      description:
        'Mark alerts read or unread, or delete one. The Alerts plugin replaced Termix\'s old '
        + 'dismiss/undismiss with these. Mutating.',
      mutating: true,
      hostArg: null,
      inputSchema: {
        action: z.enum(['read', 'unread', 'delete']),
        alertIds: z.array(z.number().int().positive()).min(1).describe('Alert ids from the alerts tool'),
      },
      handler: async (args, ctx) => {
        if (args.action === 'delete') {
          const results = [];
          for (const id of args.alertIds) {
            results.push({ id, ...(await ctx.client.del(`/plugin-api/alerts/items/${id}`)) });
          }
          return { deleted: results };
        }
        return ctx.client.post('/plugin-api/alerts/items/read', {
          ids: args.alertIds,
          read: args.action === 'read',
        });
      },
    },
  ];
}
