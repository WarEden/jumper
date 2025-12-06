/**
 * jumper import
 *
 * Import secrets from a .env file.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const importCommand = {
  name: 'import',
  description: 'Import secrets from .env file',
  usage: 'jumper import [file]',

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

    // Get file path
    const filePath = args[0] || '.env';
    const fullPath = path.resolve(filePath);

    if (!fs.existsSync(fullPath)) {
      output.error(`File not found: ${filePath}`);
      process.exit(1);
    }

    // Parse .env file
    const content = fs.readFileSync(fullPath, 'utf-8');
    const secrets = parseEnvFile(content);

    if (Object.keys(secrets).length === 0) {
      output.warn('No secrets found in file');
      return;
    }

    output.log(`Found ${Object.keys(secrets).length} secrets in ${filePath}`);
    output.log('');

    // Show preview
    for (const key of Object.keys(secrets)) {
      output.log(`  • ${key}`);
    }
    output.log('');

    const confirmed = await output.confirm(`Import to ${project}/${env}?`, true);
    if (!confirmed) {
      output.info('Cancelled');
      return;
    }

    const client = await getClient();

    const spinner = output.spinner('Importing secrets...');
    try {
      const result = await client.importSecrets(project, env, secrets);
      spinner.stop();
      output.success(
        `Imported: ${result.created} created, ${result.updated} updated, ${result.skipped} skipped`
      );
    } catch (err) {
      spinner.stop();
      output.error(`Failed to import: ${(err as Error).message}`);
      process.exit(1);
    }
  },
};

function parseEnvFile(content: string): Record<string, string> {
  const secrets: Record<string, string> = {};

  for (const line of content.split('\n')) {
    // Skip comments and empty lines
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    // Parse KEY=value
    const match = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (match) {
      const [, key, value] = match;
      // Remove surrounding quotes if present
      let cleanValue = value;
      if (
        (cleanValue.startsWith('"') && cleanValue.endsWith('"')) ||
        (cleanValue.startsWith("'") && cleanValue.endsWith("'"))
      ) {
        cleanValue = cleanValue.slice(1, -1);
      }
      secrets[key] = cleanValue;
    }
  }

  return secrets;
}
