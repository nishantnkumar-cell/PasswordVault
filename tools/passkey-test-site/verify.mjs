// What a website does with a passkey: check a registration and a sign-in the
// way WebAuthn Level 3 asks (sections 7.1 and 7.2), reporting every check by
// name so a failing authenticator can be diagnosed. For testing only.

import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";

export const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
export const unb64 = (text) => Buffer.from(String(text ?? ""), "base64url");
const sha256 = (data) => createHash("sha256").update(data).digest();

/** Decode one CBOR value at `at`: what authenticators send, nothing more. */
export function decodeCbor(buf, at = 0) {
  const need = (n) => {
    if (at + n > buf.length) throw new Error("CBOR ends early");
  };
  need(1);
  const major = buf[at] >> 5;
  let arg = buf[at] & 31;
  at += 1;
  if (arg >= 24) {
    const size = { 24: 1, 25: 2, 26: 4 }[arg];
    if (!size) throw new Error("unsupported CBOR length");
    need(size);
    arg = buf.readUIntBE(at, size);
    at += size;
  }
  switch (major) {
    case 0:
      return [arg, at];
    case 1:
      return [-1 - arg, at];
    case 2:
    case 3: {
      need(arg);
      const part = buf.subarray(at, at + arg);
      return [major === 2 ? part : part.toString("utf8"), at + arg];
    }
    case 4: {
      const list = [];
      for (let i = 0; i < arg; i++) [list[i], at] = decodeCbor(buf, at);
      return [list, at];
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < arg; i++) {
        let key, value;
        [key, at] = decodeCbor(buf, at);
        [value, at] = decodeCbor(buf, at);
        if (map.has(key)) throw new Error("CBOR map repeats a key");
        map.set(key, value);
      }
      return [map, at];
    }
    case 7:
      if (arg === 20 || arg === 21) return [arg === 21, at];
      if (arg === 22) return [null, at];
      throw new Error("unsupported CBOR value");
    default:
      throw new Error("unsupported CBOR type");
  }
}

/** Split `authenticatorData` into its parts. */
export function parseAuthData(data) {
  if (data.length < 37) throw new Error("authenticator data is too short");
  const flags = data[32];
  const out = {
    rpIdHash: data.subarray(0, 32),
    present: !!(flags & 0x01),
    verified: !!(flags & 0x04),
    backupEligible: !!(flags & 0x08),
    backedUp: !!(flags & 0x10),
    attested: !!(flags & 0x40),
    extensions: !!(flags & 0x80),
    signCount: data.readUInt32BE(33),
  };
  let at = 37;
  if (out.attested) {
    if (data.length < at + 18) throw new Error("credential data is too short");
    out.aaguid = data.subarray(at, at + 16).toString("hex");
    const length = data.readUInt16BE(at + 16);
    at += 18;
    if (data.length < at + length) throw new Error("credential ID is cut off");
    out.credentialId = data.subarray(at, at + length);
    [out.coseKey, at] = decodeCbor(data, at + length);
  }
  if (out.extensions) [, at] = decodeCbor(data, at);
  if (at !== data.length) throw new Error("authenticator data has extra bytes");
  return out;
}

/** The public key of a COSE_Key map: ES256, EdDSA or RS256. */
export function publicKeyFromCose(cose) {
  const alg = cose.get(3);
  if (alg === -7 && cose.get(1) === 2 && cose.get(-1) === 1) {
    return { alg, key: createPublicKey({ format: "jwk", key: { kty: "EC", crv: "P-256", x: b64(cose.get(-2)), y: b64(cose.get(-3)) } }) };
  }
  if (alg === -8 && cose.get(1) === 1 && cose.get(-1) === 6) {
    return { alg, key: createPublicKey({ format: "jwk", key: { kty: "OKP", crv: "Ed25519", x: b64(cose.get(-2)) } }) };
  }
  if (alg === -257 && cose.get(1) === 3) {
    return { alg, key: createPublicKey({ format: "jwk", key: { kty: "RSA", n: b64(cose.get(-1)), e: b64(cose.get(-2)) } }) };
  }
  throw new Error(`unsupported key type or algorithm ${alg}`);
}

class Checks {
  list = [];
  add(name, ok, detail = "") {
    this.list.push({ name, ok: !!ok, detail });
    return !!ok;
  }
  /** A fact worth showing that cannot fail. */
  note(name, detail) {
    this.list.push({ name, ok: null, detail });
  }
  get passed() {
    return this.list.every((c) => c.ok !== false);
  }
}

function checkClientData(checks, json, type, expected) {
  let data;
  try {
    data = JSON.parse(json.toString("utf8"));
  } catch {
    checks.add("Client data is JSON", false);
    return;
  }
  checks.add(`Type is ${type}`, data.type === type, data.type);
  checks.add("Challenge is the one sent", data.challenge === expected.challenge);
  checks.add("Origin is this site", data.origin === expected.origin, data.origin);
  checks.add("Not from a cross-origin frame", data.crossOrigin !== true);
}

function checkAuthData(checks, auth, expected) {
  checks.add("Relying party is this site", auth.rpIdHash.equals(sha256(expected.rpId)), expected.rpId);
  checks.add("User was present", auth.present);
  if (expected.requireVerification) checks.add("User was verified (required)", auth.verified);
  else checks.note("User verified", auth.verified ? "yes" : "no");
  checks.add("Backup flags are consistent", auth.backupEligible || !auth.backedUp);
  checks.note("Backup (synced passkey)", auth.backupEligible ? (auth.backedUp ? "eligible and backed up" : "eligible") : "no");
  checks.note("Signature counter", String(auth.signCount));
}

/**
 * Check what `navigator.credentials.create` returned. `credential` holds
 * base64url strings: id, clientDataJSON, attestationObject and, if the
 * browser gave them, publicKey and authenticatorData.
 */
export function verifyRegistration(credential, expected) {
  const checks = new Checks();
  let stored;
  try {
    const clientData = unb64(credential.clientDataJSON);
    checkClientData(checks, clientData, "webauthn.create", expected);
    const bytes = unb64(credential.attestationObject);
    const [attestation, end] = decodeCbor(bytes);
    checks.add("Attestation object is complete", end === bytes.length);
    const data = attestation.get("authData");
    checks.note("Attestation format", String(attestation.get("fmt")));
    const auth = parseAuthData(data);
    checkAuthData(checks, auth, expected);
    if (!checks.add("A credential is included", auth.attested)) throw new Error("no credential data");
    const { alg, key } = publicKeyFromCose(auth.coseKey);
    checks.add("Algorithm was asked for", expected.algorithms.includes(alg), String(alg));
    checks.add("Credential ID matches", b64(auth.credentialId) === credential.id);
    const spki = key.export({ type: "spki", format: "der" });
    if (credential.publicKey) {
      checks.add("getPublicKey() matches the credential", spki.equals(unb64(credential.publicKey)));
    }
    if (credential.authenticatorData) {
      checks.add("getAuthenticatorData() matches", data.equals(unb64(credential.authenticatorData)));
    }
    checks.note("Authenticator model (AAGUID)", auth.aaguid);
    stored = { id: credential.id, alg, publicKey: b64(spki), signCount: auth.signCount, backupEligible: auth.backupEligible };
  } catch (e) {
    checks.add("Response can be read", false, e.message);
  }
  return { ok: checks.passed && !!stored, checks: checks.list, credential: checks.passed ? stored : undefined };
}

/**
 * Check what `navigator.credentials.get` returned against a credential saved
 * by `verifyRegistration` (with the account's `userHandle` added).
 */
export function verifyAssertion(credential, expected, stored) {
  const checks = new Checks();
  let signCount;
  try {
    if (!checks.add("Passkey is registered here", stored && stored.id === credential.id)) throw new Error("unknown passkey");
    const clientData = unb64(credential.clientDataJSON);
    checkClientData(checks, clientData, "webauthn.get", expected);
    const data = unb64(credential.authenticatorData);
    const auth = parseAuthData(data);
    checkAuthData(checks, auth, expected);
    if (credential.userHandle) checks.add("User handle is the account's", credential.userHandle === stored.userHandle);
    else checks.add("User handle present when signing in without a name", !expected.usernameless);
    checks.add("Backup eligibility unchanged", auth.backupEligible === stored.backupEligible);
    const key = createPublicKey({ key: unb64(stored.publicKey), format: "der", type: "spki" });
    const signed = Buffer.concat([data, sha256(clientData)]);
    const digest = stored.alg === -8 ? null : "sha256";
    checks.add("Signature is valid", verifySignature(digest, signed, key, unb64(credential.signature)));
    signCount = auth.signCount;
    const counterOk = (signCount === 0 && stored.signCount === 0) || signCount > stored.signCount;
    checks.add("Counter did not go backwards", counterOk, `${stored.signCount} → ${signCount}`);
  } catch (e) {
    checks.add("Response can be read", false, e.message);
  }
  return { ok: checks.passed, checks: checks.list, signCount };
}
