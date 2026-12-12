// The session token the fixture's TypeScript service issues hashes with
// SHA-1, which is the misuse this file is labelled for. Reach: the
// route in routes.ts calls issueToken for every login request.
import { createHash } from 'node:crypto';

export function issueToken(subject: string): string {
  return createHash('sha1').update(subject).digest('hex');
}
