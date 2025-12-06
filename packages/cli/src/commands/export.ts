/**
 * jumper export
 *
 * Export secrets to stdout or file.
 */

import * as fs from 'node:fs';
import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const exportCommand = {
  name: 'export',
  description: 'Export secrets',
  usage: 'jumper export [--format=env|json] [--output=file]',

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

    // Parse args
    let format = 'env';
    let outputFile: string | null = null;

    for (const arg of args) {
      if (arg.startsWith('--format=')) {
        format = arg.slice('--format='.length);
      } else if (arg.startsWith('--output=') || arg.startsWith('-o=')) {
        outputFile = arg.split('=')[1];
      } else if (arg === '--json') {
        format = 'json';
      }
    }

    const client = await getClient();

    try {
      const secrets = await client.exportSecrets(project, env);

      let content: string;
      if (format === 'json') {
        content = JSON.stringify(secrets, null, 2);
      } else {
        // .env format
        content = Object.entries(secrets)
          .map(([key, value]) => {
            // Quote values that contain special characters
            if (value.includes(' ') || value.includes('"') || value.includes('\n')) {
              return `${key}="${value.replace(/"/g, '\\"')}"`;
            }
            return `${key}=${value}`;
          })
          .join('\n');
      }

      if (outputFile) {
        fs.writeFileSync(outputFile, content + '\n');
        output.success(`Exported ${Object.keys(secrets).length} secrets to ${outputFile}`);
      } else {
        // Output to stdout
        console.log(content);
      }
    } catch (err) {
      output.error(`Failed to export: ${(err as Error).message}`);
      process.exit(1);
    }
  },
};
