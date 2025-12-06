/**
 * jumper login
 *
 * Authenticate with Jumper using OAuth via browser.
 */

import { loadGlobalConfig, saveCredentials } from '../config.js';
import * as output from '../output.js';

export const loginCommand = {
  name: 'login',
  description: 'Authenticate with Jumper',
  usage: 'jumper login',

  async run(_args: string[]): Promise<void> {
    const config = loadGlobalConfig();

    output.header('Login to Jumper');
    output.log('');

    // For now, we'll do a mock login flow
    // In production, this would open a browser for OAuth

    output.info(`API URL: ${config.apiUrl}`);
    output.log('');

    // Mock OAuth flow
    output.warn('Mock login mode - no real OAuth in this version');
    output.log('');

    const email = await output.prompt('Enter your email: ');
    if (!email) {
      output.error('Email is required');
      process.exit(1);
    }

    // Simulate login
    const spinner = output.spinner('Authenticating...');

    // Fake delay
    await new Promise((resolve) => setTimeout(resolve, 1000));

    // Generate mock credentials
    const userId = `user_${Date.now()}`;
    const deviceToken = `jp_${Buffer.from(email).toString('base64').slice(0, 20)}`;

    // Save credentials
    saveCredentials({
      deviceToken,
      userId,
      userEmail: email,
    });

    spinner.stop();
    output.success(`Logged in as ${email}`);
    output.log('');
    output.dim('Run `jumper init` to set up a project in this directory');
  },
};
