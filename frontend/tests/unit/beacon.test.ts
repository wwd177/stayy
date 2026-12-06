import { webcrypto } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { b64uToBytes, decryptBeaconEnvelope } from '../../src/net/beacon';
import type { BeaconEnvelope, DecryptedBeaconPayload } from '../../src/types/protocol';

if (!globalThis.window.crypto?.subtle) {
  Object.defineProperty(globalThis.window, 'crypto', {
    value: webcrypto,
    configurable: true,
  });
}

function bytesToB64u(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

async function encryptBeaconEnvelope(
  payload: DecryptedBeaconPayload,
  secretToken: string,
  iter = 1000
): Promise<BeaconEnvelope> {
  const salt = new Uint8Array(16).map((_, idx) => idx + 1);
  const nonce = new Uint8Array(16).map((_, idx) => idx + 17);
  const pt = new TextEncoder().encode(JSON.stringify(payload));

  const baseKey = await webcrypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secretToken.trim()),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const derived = new Uint8Array(
    await webcrypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, baseKey, 512)
  );
  const encKey = await webcrypto.subtle.importKey(
    'raw',
    derived.slice(0, 32),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const macKey = await webcrypto.subtle.importKey(
    'raw',
    derived.slice(32, 64),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const ct = new Uint8Array(pt.length);
  const blocks = Math.ceil(pt.length / 32);
  for (let idx = 0; idx < blocks; idx++) {
    const blkIn = new Uint8Array(20);
    blkIn.set(nonce, 0);
    new DataView(blkIn.buffer).setUint32(16, idx, false);
    const ks = new Uint8Array(await webcrypto.subtle.sign('HMAC', encKey, blkIn));
    const start = idx * 32;
    const end = Math.min(start + 32, pt.length);
    for (let j = start; j < end; j++) ct[j] = pt[j] ^ ks[j - start];
  }

  const tagPrefix = new TextEncoder().encode('STAYY-BEACON-V1');
  const macInput = new Uint8Array(tagPrefix.length + salt.length + nonce.length + ct.length);
  macInput.set(tagPrefix, 0);
  macInput.set(salt, tagPrefix.length);
  macInput.set(nonce, tagPrefix.length + salt.length);
  macInput.set(ct, tagPrefix.length + salt.length + nonce.length);
  const mac = new Uint8Array(await webcrypto.subtle.sign('HMAC', macKey, macInput));

  return {
    v: 1,
    iter,
    salt: bytesToB64u(salt),
    nonce: bytesToB64u(nonce),
    ct: bytesToB64u(ct),
    mac: bytesToB64u(mac),
  };
}

describe('beacon envelope crypto', () => {
  it('decodes base64url payloads cleanly without padding', () => {
    const raw = b64uToBytes('aGVsbG8td29ybGQ');
    expect(new TextDecoder().decode(raw)).toBe('hello-world');
  });

  it('decrypts a valid v1 HMAC+PBKDF2 beacon envelope and rejects tampered ciphertext or wrong token', async () => {
    const payload: DecryptedBeaconPayload = {
      url: 'https://demo.trycloudflare.com',
      port: 8766,
      ts: 1733150000,
    };
    const env = await encryptBeaconEnvelope(payload, 'token-abc-123');
    const decrypted = await decryptBeaconEnvelope(env, '  token-abc-123  ');
    expect(decrypted).toEqual(payload);

    await expect(decryptBeaconEnvelope(env, 'wrong-token')).rejects.toThrow('BEACON_MAC_MISMATCH');

    const ctBytes = b64uToBytes(env.ct);
    ctBytes[0] ^= 0xff;
    await expect(
      decryptBeaconEnvelope({ ...env, ct: bytesToB64u(ctBytes) }, 'token-abc-123')
    ).rejects.toThrow('BEACON_MAC_MISMATCH');
  });
});
