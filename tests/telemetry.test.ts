import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildOtlpLogPayload,
  buildOtlpTracePayload,
  redactSensitiveStrings,
  sanitizeErrorMessage
} from '../functions/api/_telemetry.ts';
import { onRequest } from '../functions/api/_middleware.ts';

describe('Telemetry & Middleware Sanitization', () => {
  const secretJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SuperSecretJwtSignature999';
  const secretBearer = 'Bearer tok_live_secret_abc123XYZ';
  const secretPem =
    '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----';
  const secretClient = 'client_secret=cs_live_verysecret_42';
  const secretJson = '{"api_key":"ak_live_987654","password":"pw_secret_value"}';

  it('scrubs Bearer tokens, JWTs, PEM blocks, and client/api secrets in sanitizeErrorMessage', () => {
    const raw = `Upstream failed: ${secretBearer} jwt=${secretJwt} ${secretPem} ${secretClient} ${secretJson}`;
    const sanitized = sanitizeErrorMessage(raw);
    const result = redactSensitiveStrings(raw);

    assert.equal(result.changed, true);
    assert.equal(sanitized, result.redacted);
    assert.ok(!sanitized.includes('tok_live_secret_abc123XYZ'));
    assert.ok(!sanitized.includes('SuperSecretJwtSignature999'));
    assert.ok(!sanitized.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!sanitized.includes('cs_live_verysecret_42'));
    assert.ok(!sanitized.includes('ak_live_987654'));
    assert.ok(!sanitized.includes('pw_secret_value'));
    assert.ok(sanitized.includes('***REDACTED***'));
    assert.ok(sanitized.includes('***REDACTED_PEM***'));
  });

  it('scrubs sensitive errorMessage values in buildOtlpTracePayload and buildOtlpLogPayload', () => {
    const rawError = `Auth error ${secretBearer} ${secretJwt} ${secretPem} ${secretClient}`;

    const tracePayload = buildOtlpTracePayload({
      serviceName: 'zerotrust-lab-devsecops-gatekeeper',
      scopeName: 'test',
      traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
      spanId: '00f067aa0ba902b7',
      method: 'POST',
      path: '/api/devsecops-gatekeeper/evaluate-pr',
      status: 500,
      latencyMs: 12,
      sessionId: 'sess-1',
      redactionApplied: false,
      startUnixNano: '1000000',
      endUnixNano: '2000000',
      errorMessage: rawError
    });

    const traceJson = JSON.stringify(tracePayload);
    assert.ok(!traceJson.includes('tok_live_secret_abc123XYZ'));
    assert.ok(!traceJson.includes('SuperSecretJwtSignature999'));
    assert.ok(!traceJson.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!traceJson.includes('cs_live_verysecret_42'));

    const logPayload = buildOtlpLogPayload({
      serviceName: 'zerotrust-lab-devsecops-gatekeeper',
      scopeName: 'test',
      traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
      spanId: '00f067aa0ba902b7',
      method: 'POST',
      path: '/api/devsecops-gatekeeper/evaluate-pr',
      status: 500,
      latencyMs: 12,
      sessionId: 'sess-1',
      redactionApplied: false,
      endUnixNano: '2000000',
      errorMessage: rawError
    });

    const logJson = JSON.stringify(logPayload);
    assert.ok(!logJson.includes('tok_live_secret_abc123XYZ'));
    assert.ok(!logJson.includes('SuperSecretJwtSignature999'));
    assert.ok(!logJson.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!logJson.includes('cs_live_verysecret_42'));

    const attrs = logPayload.resourceLogs[0].scopeLogs[0].logRecords[0].attributes as Array<{
      key: string;
      value: { boolValue?: boolean };
    }>;
    const redactionAttr = attrs.find((a) => a.key === '0trust.redaction_applied');
    assert.equal(redactionAttr?.value.boolValue, true);
  });

  it('sanitizes console.error, OTLP exports, and omits raw error from HTTP 500 response in _middleware', async () => {
    const capturedConsoleErrors: string[] = [];
    const capturedOtlpBodies: string[] = [];
    const pendingPromises: Promise<unknown>[] = [];

    const originalConsoleError = console.error;
    const originalFetch = globalThis.fetch;

    console.error = (...args: unknown[]) => {
      capturedConsoleErrors.push(args.map((a) => String(a)).join(' '));
    };
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      capturedOtlpBodies.push(String(init?.body || ''));
      return new Response('{}', { status: 200 });
    }) as typeof fetch;

    try {
      const res = await onRequest({
        request: new Request('https://lab.0trust.dev/api/devsecops-gatekeeper/evaluate-pr', {
          method: 'POST',
          headers: {
            Authorization: secretBearer
          }
        }),
        env: {
          ENVIRONMENT: 'test',
          LAB_SLUG: 'devsecops-gatekeeper',
          OTLP_ENDPOINT: 'https://otlp.example.com'
        },
        next: async () => {
          throw new Error(
            `Boom ${secretBearer} ${secretJwt} ${secretPem} ${secretClient}`
          );
        },
        waitUntil: (promise: Promise<unknown>) => {
          pendingPromises.push(promise);
        }
      });

      assert.equal(res.status, 500);
      const bodyText = await res.text();
      const bodyJson = JSON.parse(bodyText) as { error: string; trace_id: string };
      assert.equal(bodyJson.error, 'INTERNAL_EDGE_ERROR');
      assert.ok(bodyJson.trace_id);
      assert.ok(!bodyText.includes('Boom'));
      assert.ok(!bodyText.includes('tok_live_secret_abc123XYZ'));
      assert.ok(!bodyText.includes('SuperSecretJwtSignature999'));
      assert.ok(!bodyText.includes('cs_live_verysecret_42'));

      await Promise.allSettled(pendingPromises);

      assert.equal(capturedConsoleErrors.length, 1);
      const logged = capturedConsoleErrors[0];
      assert.ok(!logged.includes('tok_live_secret_abc123XYZ'));
      assert.ok(!logged.includes('SuperSecretJwtSignature999'));
      assert.ok(!logged.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
      assert.ok(!logged.includes('cs_live_verysecret_42'));

      assert.equal(capturedOtlpBodies.length, 2);
      for (const otlpBody of capturedOtlpBodies) {
        assert.ok(!otlpBody.includes('tok_live_secret_abc123XYZ'));
        assert.ok(!otlpBody.includes('SuperSecretJwtSignature999'));
        assert.ok(!otlpBody.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
        assert.ok(!otlpBody.includes('cs_live_verysecret_42'));
      }
    } finally {
      console.error = originalConsoleError;
      globalThis.fetch = originalFetch;
    }
  });
});
