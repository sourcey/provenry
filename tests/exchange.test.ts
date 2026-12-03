import assert from "node:assert/strict";
import { test } from "node:test";
import { z } from "zod";
import {
  credentialCarrier,
  exchangeRecordCoreSchema,
  exchangeRecordSchema,
  MAXIMUM_RECORDED_HEADERS,
  recordableResponseHeaders,
  sealExchangeRecord,
  verifyExchangeRecord,
} from "../modules/exchange/src/records.js";
import { digest, sha256Bytes } from "../modules/primitives/src/index.js";

const body = (text: string, mediaType = "application/json") => {
  const bytes = new TextEncoder().encode(text);
  return {
    media_type: mediaType,
    content_digest: sha256Bytes(bytes),
    content_bytes: bytes.byteLength,
  };
};

const responded = {
  started_at: "2026-10-06T10:00:00.000Z",
  finished_at: "2026-10-06T10:00:00.250Z",
  outcome: "responded" as const,
  request: {
    method: "POST" as const,
    url: "https://api.example.com/v1/messages",
    header_names: ["accept", "authorization", "content-type"],
    credentials: [
      {
        handle_digest: digest({ handle: "cred_01" }),
        scheme: "bearer" as const,
        header_name: "authorization",
      },
    ],
    body: body('{"to":"sink@example.com"}'),
  },
  response: {
    status: 201,
    headers: [
      ["content-type", "application/json"],
      ["x-ratelimit-remaining", "99"],
    ] as [string, string][],
    body: body('{"id":"msg_1"}'),
  },
};

test("an exchange seals its physical facts and verifies byte for byte", () => {
  const sealed = sealExchangeRecord(responded);
  assert.equal(sealed.exchange_digest, digest(exchangeRecordCoreSchema.parse(responded)));
  assert.deepEqual(verifyExchangeRecord(sealed), sealed);
  assert.equal(sealed.outcome, "responded");
  if (sealed.outcome !== "responded") return;
  assert.throws(
    () => verifyExchangeRecord({ ...sealed, response: { ...sealed.response, status: 200 } }),
    /does not match/u,
  );
});

test("a sealed record travels in a schema that holds it to its digest", () => {
  const sealed = sealExchangeRecord(responded);
  assert.deepEqual(exchangeRecordSchema.parse(sealed), sealed);
  assert.throws(
    () => exchangeRecordSchema.parse({ ...sealed, started_at: "2026-10-06T09:59:59.000Z" }),
    /does not match/u,
  );
  assert.throws(() => exchangeRecordSchema.parse(exchangeRecordCoreSchema.parse(responded)));
  // An API document can describe it: the schema renders as JSON Schema, of its shape alone.
  assert.doesNotThrow(() =>
    z.toJSONSchema(exchangeRecordSchema, { target: "draft-2020-12", unrepresentable: "throw" }),
  );
});

test("an exchange never carries a secret or a cookie", () => {
  assert.deepEqual(
    Object.keys(sealExchangeRecord(responded).request.credentials[0] as object).sort(),
    ["handle_digest", "header_name", "scheme"],
    "a credential is a handle digest, a scheme and its carrier only",
  );
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        response: {
          ...responded.response,
          headers: [
            ["content-type", "application/json"],
            ["set-cookie", "session=secret"],
          ] as [string, string][],
        },
      }),
    /never recorded/u,
  );
  assert.throws(() => recordableResponseHeaders([["Set-Cookie", "a=b"]]), /never recorded/u);
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        request: { ...responded.request, url: "https://user:pass@api.example.com/v1/messages" },
      }),
    /no credentials or fragment/u,
  );
});

test("an exchange binds each credential to the header or form body that carried it", () => {
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        request: { ...responded.request, header_names: ["accept", "content-type"] },
      }),
    /names a header the request sent/u,
  );
  const clientSecret = {
    handle_digest: digest({ handle: "client" }),
    scheme: "form" as const,
    field: "client_secret",
  };
  const refresh = {
    ...responded,
    request: {
      ...responded.request,
      url: "https://auth.example.com/oauth/token",
      header_names: ["accept", "content-type"],
      credentials: [
        clientSecret,
        {
          handle_digest: digest({ handle: "refresh" }),
          scheme: "form" as const,
          field: "refresh_token",
        },
      ],
      body: body("grant_type=refresh_token", "application/x-www-form-urlencoded"),
    },
  };
  assert.deepEqual(verifyExchangeRecord(sealExchangeRecord(refresh)), sealExchangeRecord(refresh));
  assert.throws(
    () =>
      sealExchangeRecord({
        ...refresh,
        request: { ...refresh.request, body: body("{}") },
      }),
    /travels in a form body/u,
  );
  assert.throws(
    () =>
      sealExchangeRecord({
        ...refresh,
        request: { ...refresh.request, credentials: [...refresh.request.credentials].reverse() },
      }),
    /one per header or field/u,
  );
  assert.throws(
    () =>
      sealExchangeRecord({
        ...refresh,
        request: {
          ...refresh.request,
          credentials: [clientSecret, clientSecret],
        },
      }),
    /one per header or field/u,
  );
});

test("request header names and response headers are canonical", () => {
  const mirrored = sealExchangeRecord({
    ...responded,
    request: {
      ...responded.request,
      header_names: ["accept", "authorization", "content-type", "mcp-param-project_id"],
    },
  });
  assert.equal(mirrored.request.header_names.at(-1), "mcp-param-project_id");
  assert.throws(() =>
    sealExchangeRecord({
      ...responded,
      request: { ...responded.request, header_names: ["accept", "authorization", "Content-Type"] },
    }),
  );
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        request: {
          ...responded.request,
          header_names: ["content-type", "accept", "authorization"],
        },
      }),
    /sorted and unique/u,
  );
  assert.deepEqual(
    recordableResponseHeaders([
      ["X-RateLimit-Remaining", " 99 "],
      ["Content-Type", "application/json"],
      ["content-type", "application/json"],
      ["retry-after", ""],
    ]),
    [
      ["content-type", "application/json"],
      ["x-ratelimit-remaining", "99"],
    ],
  );
  const many = Array.from(
    { length: MAXIMUM_RECORDED_HEADERS + 1 },
    (_, index) => [`x-h${index}`, "1"] as const,
  );
  assert.throws(() => recordableResponseHeaders(many), /at most/u);
});

test("query credentials are recorded only as a handle digest in one named parameter", () => {
  const credential = {
    handle_digest: digest({ handle: "query-key" }),
    scheme: "query" as const,
    parameter: "api_key",
  };
  const request = {
    ...responded.request,
    url: `https://api.example.com/v1/messages?api_key=${encodeURIComponent(credential.handle_digest)}`,
    credentials: [credential],
  };
  const sealed = sealExchangeRecord({ ...responded, request });
  assert.deepEqual(verifyExchangeRecord(sealed), sealed);
  assert.equal(credentialCarrier(credential), "query:api_key");
  for (const url of [
    "https://api.example.com/v1/messages",
    "https://api.example.com/v1/messages?api_key=actual-secret",
    `${request.url}&api_key=actual-secret`,
  ])
    assert.throws(
      () => sealExchangeRecord({ ...responded, request: { ...request, url } }),
      /handle digest only/u,
    );
});

test("a signing credential is recorded as its algorithm and the header its signature travelled in", () => {
  const credential = {
    handle_digest: digest({ handle: "signing-key" }),
    scheme: "signature" as const,
    algorithm: "aws4-hmac-sha256" as const,
    header_name: "authorization",
  };
  const request = {
    ...responded.request,
    header_names: ["authorization", "content-type", "x-amz-content-sha256", "x-amz-date"],
    credentials: [credential],
  };
  const sealed = sealExchangeRecord({ ...responded, request });
  assert.deepEqual(verifyExchangeRecord(sealed), sealed);
  assert.equal(credentialCarrier(credential), "header:authorization");
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        request: { ...request, header_names: ["content-type", "x-amz-date"] },
      }),
    /header the request sent/u,
  );
  assert.throws(() =>
    sealExchangeRecord({
      ...responded,
      request: { ...request, credentials: [{ ...credential, algorithm: "hmac-sha1" as never }] },
    }),
  );
  // One signature per header: a bearer token cannot travel in the header a signature took.
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        request: {
          ...request,
          credentials: [credential, { ...responded.request.credentials[0] }] as never,
        },
      }),
    /one per header/u,
  );
});

test("a request two keys sign is recorded as each algorithm and the header its signature travelled in", () => {
  const signatures = [
    {
      handle_digest: digest({ handle: "cdp-api-key" }),
      scheme: "signature" as const,
      algorithm: "coinbase-cdp-jwt" as const,
      header_name: "authorization",
    },
    {
      handle_digest: digest({ handle: "cdp-wallet-secret" }),
      scheme: "signature" as const,
      algorithm: "coinbase-cdp-wallet-jwt" as const,
      header_name: "x-wallet-auth",
    },
  ];
  const request = {
    ...responded.request,
    header_names: ["authorization", "content-type", "x-wallet-auth"],
    credentials: signatures,
  };
  const sealed = sealExchangeRecord({ ...responded, request });
  assert.deepEqual(verifyExchangeRecord(sealed), sealed);
  assert.deepEqual(signatures.map(credentialCarrier), [
    "header:authorization",
    "header:x-wallet-auth",
  ]);
});

test("a status outside the defined classes is still the response a service gave", () => {
  const refused = sealExchangeRecord({
    ...responded,
    response: { ...responded.response, status: 999, body: body("", "text/html") },
  });
  assert.equal(refused.outcome === "responded" && refused.response.status, 999);
});

test("GET carries no body and an exchange cannot finish before it starts", () => {
  assert.throws(
    () =>
      sealExchangeRecord({
        ...responded,
        request: { ...responded.request, method: "GET" },
      }),
    /GET or HEAD request carries no body/u,
  );
  assert.throws(
    () => sealExchangeRecord({ ...responded, finished_at: "2026-10-06T09:59:59.000Z" }),
    /finish before it starts/u,
  );
});

test("a transport failure records the request and its reason only", () => {
  const failed = sealExchangeRecord({
    started_at: responded.started_at,
    finished_at: responded.finished_at,
    outcome: "transport_error",
    request: { ...responded.request, method: "GET", body: null },
    reason: "deadline_exceeded",
  });
  assert.equal(failed.outcome, "transport_error");
  assert.deepEqual(verifyExchangeRecord(failed), failed);
});
