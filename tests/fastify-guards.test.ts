import { describe, it, expect, afterEach } from '@jest/globals';
import fastify, { type FastifyInstance } from 'fastify';
import fastifyCookie from '@fastify/cookie';

/**
 * A guard that answers 401 must end the request, also when the app's own
 * onSend hook is slow and the answer has not gone out yet (#42).
 */

import { requireAuth } from '../packages/fastify/src/middleware.js';
import { createM2MAuth } from '../packages/fastify/src/plugin.js';
import { createSessionToken } from '../packages/core/src/session.js';

const SESSION = { jwtSecret: 'guard-test-secret-not-real-32-bytes', issuer: 'gateway' };

describe('a Fastify guard with a slow onSend hook', () => {
  let app: FastifyInstance;
  let handled: number;

  async function build(preHandler: any) {
    handled = 0;
    app = fastify({ logger: false });
    await app.register(fastifyCookie, { secret: 'cookie-secret-not-real' });
    app.addHook('onSend', async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    app.post('/guarded', { preHandler: [preHandler] }, async (_request, reply) => {
      handled++;
      return reply.send({ ok: true });
    });
  }

  afterEach(() => app.close());

  const session = requireAuth(SESSION);
  const m2m = createM2MAuth({ issuer: 'https://identity.example.com', audience: 'api' } as any);

  it.each([
    ['requireAuth, no token', session, {}, 'AUTH_MISSING_TOKEN'],
    ['requireAuth, a bad token', session, { authorization: 'Bearer nonsense' }, 'AUTH_INVALID_TOKEN'],
    ['createM2MAuth, no token', m2m, {}, 'Bearer token required'],
    ['createM2MAuth, a bad token', m2m, { authorization: 'Bearer nonsense' }, 'Invalid token'],
  ])('%s: 401, and the handler does not run', async (_name, guard, headers, code) => {
    await build(guard);
    const res = await app.inject({ method: 'POST', url: '/guarded', headers });
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(handled).toBe(0);
    expect(res.statusCode).toBe(401);
    expect(res.body).toContain(code);
  });

  it('requireAuth, a good token: the handler runs once', async () => {
    await build(session);
    const token = await createSessionToken({ fortiumUserId: 'u1', email: 'ada@fortium.test' }, SESSION);
    const res = await app.inject({
      method: 'POST',
      url: '/guarded',
      headers: { authorization: `Bearer ${token}` },
    });
    expect([res.statusCode, handled]).toEqual([200, 1]);
  });
});
