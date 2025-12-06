/**
 * jumper list
 *
 * List all secrets in an environment.
 */

import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const listCommand = {
  name: 'list',
  description: 'List all secrets',
  usage: 'jumper list',
  aliases: ['ls'],

  async run(_args: string[]): Promise<void> {
    const creds = loadCredentials();
    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    const projectConfig = loadProjectConfig();
    const envConfig = getEnvConfig();

    const project = envConfig.project || projectConfig?.project;
    const env = envConfig.env || projectConfig?.defaultEnvironment || 'development';

    if (!project) {
      output.error('Not in a Jumper project. Run `jumper init` first.');
      process.exit(1);
    }

    const client = await getClient();

    try {
      const secrets = await client.listSecrets(project, env);

      output.header(`Secrets in ${project}/${env}`);

      if (secrets.length === 0) {
        output.log('');
        output.dim('  No secrets yet. Run `jumper set <KEY> <value>` to add one.');
        return;
      }

      output.table(
        secrets.map((s) => ({
          key: s.key,
          version: `v${s.version}`,
          updated: new Date(s.updatedAt).toLocaleString(),
        })),
        [
          { header: 'Key', key: 'key' },
          { header: 'Version', key: 'version' },
          { header: 'Updated', key: 'updated' },
        ]
      );
    } catch (err) {
      output.error(`Failed to list secrets: ${(err as Error).message}`);
      process.exit(1);
    }
  },
};
