/**
 * jumper delete
 *
 * Delete a secret.
 */

import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const deleteCommand = {
  name: 'delete',
  description: 'Delete a secret',
  usage: 'jumper delete <KEY>',
  aliases: ['rm', 'remove'],

  async run(args: string[]): Promise<void> {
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

    const key = args[0];
    if (!key) {
      output.error('Secret key required: jumper delete <KEY>');
      process.exit(1);
    }

    // Confirm deletion
    const confirmed = await output.confirm(`Delete ${key} from ${project}/${env}?`, false);
    if (!confirmed) {
      output.info('Cancelled');
      return;
    }

    const client = await getClient();

    try {
      await client.deleteSecret(project, env, key);
      output.success(`Deleted ${key} from ${project}/${env}`);
    } catch (err) {
      output.error(`Failed to delete secret: ${(err as Error).message}`);
      process.exit(1);
    }
  },
};
