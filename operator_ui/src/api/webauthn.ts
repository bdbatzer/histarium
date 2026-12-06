// Passkey ceremonies. The server builds the options (py_webauthn JSON); the browser's parse*FromJSON /
// toJSON helpers are used when present, with a manual fallback for older browsers.

import type { ApiClient } from "./client";
import type { OperatorStatus } from "./types";

export function b64urlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

export function bytesToB64url(buffer: ArrayBuffer): string {
  let text = "";
  for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

function creationOptions(json: Json): CredentialCreationOptions["publicKey"] {
  const pk = PublicKeyCredential as unknown as { parseCreationOptionsFromJSON?: (j: Json) => unknown };
  if (pk.parseCreationOptionsFromJSON) return pk.parseCreationOptionsFromJSON(json) as never;
  return {
    ...json,
    challenge: b64urlToBytes(json.challenge),
    user: { ...json.user, id: b64urlToBytes(json.user.id) },
    excludeCredentials: (json.excludeCredentials ?? []).map((c: Json) => ({ ...c, id: b64urlToBytes(c.id) })),
  } as never;
}

function requestOptions(json: Json): CredentialRequestOptions["publicKey"] {
  const pk = PublicKeyCredential as unknown as { parseRequestOptionsFromJSON?: (j: Json) => unknown };
  if (pk.parseRequestOptionsFromJSON) return pk.parseRequestOptionsFromJSON(json) as never;
  return {
    ...json,
    challenge: b64urlToBytes(json.challenge),
    allowCredentials: (json.allowCredentials ?? []).map((c: Json) => ({ ...c, id: b64urlToBytes(c.id) })),
  } as never;
}

function credentialJSON(credential: PublicKeyCredential): Json {
  const withJson = credential as PublicKeyCredential & { toJSON?: () => Json };
  if (typeof withJson.toJSON === "function") return withJson.toJSON();
  const r = credential.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: bytesToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bytesToB64url(r.attestationObject);
    response.transports = r.getTransports ? r.getTransports() : [];
  } else {
    response.authenticatorData = bytesToB64url(r.authenticatorData);
    response.signature = bytesToB64url(r.signature);
    if (r.userHandle) response.userHandle = bytesToB64url(r.userHandle);
  }
  return {
    id: credential.id,
    rawId: bytesToB64url(credential.rawId),
    type: credential.type,
    response,
    clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment,
  };
}

export function passkeysAvailable(): boolean {
  return typeof window !== "undefined" && window.isSecureContext && "PublicKeyCredential" in window;
}

async function get(client: ApiClient, optionsPath: string, verifyPath: string): Promise<OperatorStatus> {
  const options = await client.request<Json>("POST", optionsPath, { raw: true });
  const credential = (await navigator.credentials.get({ publicKey: requestOptions(options) })) as PublicKeyCredential | null;
  if (!credential) throw new Error("no passkey was selected");
  return client.request<OperatorStatus>("POST", verifyPath, { json: credentialJSON(credential), raw: true });
}

export async function enroll(client: ApiClient, code: string, label: string): Promise<OperatorStatus> {
  const options = await client.request<Json>("POST", "/api/auth/enroll/options", { json: { code, label }, raw: true });
  const credential = (await navigator.credentials.create({ publicKey: creationOptions(options) })) as PublicKeyCredential | null;
  if (!credential) throw new Error("no passkey was created");
  return client.request<OperatorStatus>("POST", "/api/auth/enroll/verify", { json: credentialJSON(credential), raw: true });
}

export const login = (client: ApiClient) => get(client, "/api/auth/login/options", "/api/auth/login/verify");

/** A passkey assertion for one step-up challenge (the server's options); the request is then retried with it. */
export async function stepUpAssertion(options: Json): Promise<Json> {
  const credential = (await navigator.credentials.get({ publicKey: requestOptions(options) })) as PublicKeyCredential | null;
  if (!credential) throw new Error("no passkey was selected");
  return credentialJSON(credential);
}
