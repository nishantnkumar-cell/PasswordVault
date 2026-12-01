import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { createSite } from "../server.mjs";
import { b64, decodeCbor, unb64, verifyAssertion, verifyRegistration } from "../verify.mjs";

const sha256 = (d) => createHash("sha256").update(d).digest();
const failed = (result) => result.checks.filter((c) => c.ok === false).map((c) => c.name);
const expected = (fixture, part, extra = {}) => ({
  challenge: part.challenge,
  origin: fixture.origin,
  rpId: fixture.rpId,
  requireVerification: true,
  algorithms: [-7],
  ...extra,
});

// One registration and one sign-in, with what the website sent for each.
function sample() {
  const origin = "https://site.example";
  const rpId = "site.example";
  const userHandle = b64(randomBytes(16));
  const key = softwareKey("ec");
  const registration = { challenge: b64(randomBytes(32)) };
  registration.credential = key.create({ challenge: registration.challenge, rp: { id: rpId } }, origin);
  const assertion = { challenge: b64(randomBytes(32)) };
  assertion.credential = key.get({ challenge: assertion.challenge, rpId }, origin, userHandle);
  return { origin, rpId, userHandle, registration, assertion };
}

function accepts(fixture) {
  const made = verifyRegistration(fixture.registration.credential, expected(fixture, fixture.registration));
  assert.deepEqual(failed(made), []);
  assert.ok(made.ok);
  const stored = { ...made.credential, userHandle: fixture.userHandle };
  const how = expected(fixture, fixture.assertion, { usernameless: true });
  const used = verifyAssertion(fixture.assertion.credential, how, stored);
  assert.deepEqual(failed(used), []);
  assert.ok(used.ok);
  return stored;
}

// A registration and sign-in made by another program, to check it against this
// website: PASSKEY_FIXTURE names a JSON file shaped like `sample()`.
const outside = process.env.PASSKEY_FIXTURE;
test("another authenticator's passkey is accepted", { skip: !outside && "PASSKEY_FIXTURE is not set" }, () => {
  accepts(JSON.parse(readFileSync(outside)));
});

test("anything altered is refused", () => {
  const fixture = sample();
  const stored = accepts(fixture);
  const good = fixture.assertion.credential;
  const flip = (text, at) => {
    const bytes = Buffer.from(unb64(text));
    bytes[at < 0 ? bytes.length + at : at] ^= 1;
    return b64(bytes);
  };
  const check = (credential, extra, name) => {
    const r = verifyAssertion(credential, expected(fixture, fixture.assertion, extra), stored);
    assert.equal(r.ok, false, name);
    assert.ok(failed(r).includes(name), `${name}: ${failed(r)}`);
  };
  check(good, { challenge: "other" }, "Challenge is the one sent");
  check(good, { origin: "https://evil.example" }, "Origin is this site");
  check(good, { rpId: "evil.example" }, "Relying party is this site");
  check({ ...good, signature: flip(good.signature, -1) }, {}, "Signature is valid");
  check({ ...good, authenticatorData: flip(good.authenticatorData, 36) }, {}, "Signature is valid");
  check({ ...good, userHandle: b64("someone else") }, {}, "User handle is the account's");
  assert.equal(verifyAssertion(good, expected(fixture, fixture.assertion), undefined).ok, false);
  const wrongType = verifyRegistration(
    { ...fixture.registration.credential, clientDataJSON: good.clientDataJSON },
    expected(fixture, fixture.registration),
  );
  assert.equal(wrongType.ok, false);
  assert.equal(wrongType.credential, undefined);
});

test("broken input is reported, not thrown", () => {
  const fixture = sample();
  for (const attestationObject of ["", "oA", b64(Buffer.from([0xbf])), b64(Buffer.from([0x5a, 0xff, 0xff, 0xff, 0xff]))]) {
    const credential = { ...fixture.registration.credential, attestationObject };
    const r = verifyRegistration(credential, expected(fixture, fixture.registration));
    assert.equal(r.ok, false);
  }
  assert.throws(() => decodeCbor(Buffer.from([0xa2, 0x01, 0x01, 0x01, 0x02])), /repeats/);
});

// A minimal authenticator, to drive the server over HTTP.
function softwareKey(type) {
  const { publicKey, privateKey } = type === "ed25519" ? generateKeyPairSync("ed25519") : generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const bytes = (b) => Buffer.concat([Buffer.from([0x58, b.length]), b]);
  const x = unb64(jwk.x);
  const cose =
    type === "ed25519"
      ? Buffer.concat([Buffer.from([0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21]), bytes(x)])
      : Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]), bytes(x), Buffer.from([0x22]), bytes(unb64(jwk.y))]);
  const id = randomBytes(32);
  const authData = (rpId, flags, extra = Buffer.alloc(0)) =>
    Buffer.concat([sha256(rpId), Buffer.from([flags, 0, 0, 0, 0]), extra]);
  const clientData = (kind, options, origin) =>
    Buffer.from(JSON.stringify({ type: `webauthn.${kind}`, challenge: options.challenge, origin, crossOrigin: false }));
  return {
    create(options, origin) {
      const data = authData(options.rp.id, 0x45, Buffer.concat([Buffer.alloc(16), Buffer.from([0, 32]), id, cose]));
      const object = Buffer.concat([Buffer.from("a363666d74646e6f6e656761747453746d74a068617574684461746158", "hex"), Buffer.from([data.length]), data]);
      return { id: b64(id), clientDataJSON: b64(clientData("create", options, origin)), attestationObject: b64(object) };
    },
    get(options, origin, userHandle) {
      const data = authData(options.rpId, 0x05);
      const json = clientData("get", options, origin);
      const signature = sign(type === "ed25519" ? null : "sha256", Buffer.concat([data, sha256(json)]), privateKey);
      return { id: b64(id), clientDataJSON: b64(json), authenticatorData: b64(data), signature: b64(signature), userHandle };
    },
  };
}

test("register and sign in through the server", async (t) => {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const origin = `http://localhost:${port}`;
  const server = createSite({ origin });
  await new Promise((done) => server.listen(port, "127.0.0.1", done));
  t.after(() => server.close());
  const post = async (path, body, from = origin) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: from },
      body: JSON.stringify(body),
    });
    return { status: res.status, ...(await res.json()) };
  };

  for (const type of ["ec", "ed25519"]) {
    const key = softwareKey(type);
    const o = await post("/register/options", { username: type });
    const made = await post("/register/verify", { request: o.request, credential: key.create(o.publicKey, origin) });
    assert.deepEqual(failed(made), [], type);
    // The same answer cannot be used twice.
    assert.equal((await post("/register/verify", { request: o.request, credential: {} })).status, 400);

    for (const username of [type, ""]) {
      const l = await post("/login/options", { username });
      const used = await post("/login/verify", {
        request: l.request,
        credential: key.get(l.publicKey, origin, o.publicKey.user.id),
      });
      assert.deepEqual(failed(used), [], type);
      assert.equal(used.username, type);
    }
  }
  const second = await post("/register/options", { username: "ec" });
  assert.equal(second.publicKey.excludeCredentials.length, 1);
  assert.equal((await post("/login/options", { username: "nobody" })).status, 400);
  assert.equal((await post("/accounts", {})).accounts.length, 2);
  assert.equal((await post("/reset", {}, "https://evil.example")).status, 403);
  await post("/reset", {});
  assert.equal((await post("/accounts", {})).accounts.length, 0);
  const page = await fetch(`http://127.0.0.1:${port}/`);
  assert.match(await page.text(), /Passkey test site/);
  assert.equal((await fetch(`http://127.0.0.1:${port}/../server.mjs`)).status, 404);
});
