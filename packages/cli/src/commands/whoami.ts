/**
 * jumper whoami
 *
 * Show current user info.
 */

import { loadCredentials } from '../config.js';
import * as output from '../output.js';

export const whoamiCommand = {
  name: 'whoami',
  description: 'Show current user',
  usage: 'jumper whoami',

  async run(_args: string[]): Promise<void> {
    const creds = loadCredentials();

    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    output.header('Current User');
    output.keyValue({
      Email: creds.userEmail,
      'User ID': creds.userId,
      'Token': creds.deviceToken.slice(0, 10) + '...',
    });
  },
};
