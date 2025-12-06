/**
 * jumper logout
 *
 * Revoke device token and clear local credentials.
 */

import { clearCredentials, loadCredentials } from '../config.js';
import * as output from '../output.js';

export const logoutCommand = {
  name: 'logout',
  description: 'Log out from Jumper',
  usage: 'jumper logout',

  async run(_args: string[]): Promise<void> {
    const creds = loadCredentials();

    if (!creds) {
      output.info('Not currently logged in');
      return;
    }

    // TODO: In production, revoke the device token on the server

    clearCredentials();
    output.success('Logged out successfully');
  },
};
