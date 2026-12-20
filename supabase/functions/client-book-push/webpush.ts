// Web Push for Client Book: payload encryption (RFC 8291, aes128gcm) and VAPID signing (RFC 8292).
// Uses only WebCrypto, so it runs the same in Supabase Edge Functions (Deno) and in Node.

const te = new TextEncoder();

export function b64u(buf: ArrayBuffer | Uint8Array): string {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64u(s: string): Uint8Array<ArrayBuffer> {
  let t = s.replace(/-/g, '+').replace(/_/g, '/');
  while (t.length % 4) t += '=';
  const r = atob(t);
  const o = new Uint8Array(r.length);
  for (let i = 0; i < r.length; i++) o[i] = r.charCodeAt(i);
  return o;
}

function cat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const o = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { o.set(p, i); i += p.length; }
  return o;
}

async function hkdf(salt: Uint8Array<ArrayBuffer>, ikm: Uint8Array<ArrayBuffer>, info: Uint8Array<ArrayBuffer>, bytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, bytes * 8);
  return new Uint8Array(bits);
}

/** Encrypts a payload for one push subscription. Returns the request body (aes128gcm). */
export async function encryptPayload(
  payload: Uint8Array<ArrayBuffer>,
  p256dh: string,
  auth: string,
  opts: { salt?: Uint8Array<ArrayBuffer>; serverKeys?: CryptoKeyPair } = {},
): Promise<Uint8Array<ArrayBuffer>> {
  const uaPublic = unb64u(p256dh);
  const authSecret = unb64u(auth);
  if (uaPublic.length !== 65 || uaPublic[0] !== 4) throw new Error('bad p256dh');
  if (authSecret.length !== 16) throw new Error('bad auth');

  const server = opts.serverKeys ??
    (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']) as CryptoKeyPair);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', server.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, server.privateKey, 256));

  const keyInfo = cat(te.encode('WebPush: info\0'), uaPublic, asPublic);
  const ikm = await hkdf(authSecret, ecdh, keyInfo, 32);
  const salt = opts.salt ?? crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, te.encode('Content-Encoding: nonce\0'), 12);

  const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const padded = cat(payload, new Uint8Array([2])); // single, last record
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aes, padded));

  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return cat(salt, rs, new Uint8Array([asPublic.length]), asPublic, ct);
}

export type Vapid = { key: CryptoKey; publicKey: string; subject: string };

/** Loads the VAPID signing key from a P-256 private JWK. */
export async function loadVapid(jwk: JsonWebKey, subject: string): Promise<Vapid> {
  const key = await crypto.subtle.importKey('jwk', { ...jwk, key_ops: ['sign'], ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const publicKey = b64u(cat(new Uint8Array([4]), unb64u(jwk.x as string), unb64u(jwk.y as string)));
  return { key, publicKey, subject };
}

const jwtCache = new Map<string, { h: string; exp: number }>();

/** The Authorization header value for a push endpoint. */
export async function vapidAuth(v: Vapid, endpoint: string, nowSec = Math.floor(Date.now() / 1000)): Promise<string> {
  const aud = new URL(endpoint).origin;
  const hit = jwtCache.get(aud);
  if (hit && hit.exp - nowSec > 3600) return hit.h;
  const exp = nowSec + 12 * 3600;
  const head = b64u(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(te.encode(JSON.stringify({ aud, exp, sub: v.subject })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, v.key, te.encode(`${head}.${body}`));
  const h = `vapid t=${head}.${body}.${b64u(sig)}, k=${v.publicKey}`;
  jwtCache.set(aud, { h, exp });
  return h;
}

export type Sub = { endpoint: string; p256dh: string; auth: string };

/** Sends one push message. Returns the push service's HTTP status (0 when it could not be reached). */
export async function sendPush(v: Vapid, sub: Sub, data: unknown, ttlSec: number): Promise<number> {
  const body = await encryptPayload(te.encode(JSON.stringify(data)), sub.p256dh, sub.auth);
  try {
    const r = await fetch(sub.endpoint, {
      method: 'POST',
      headers: {
        Authorization: await vapidAuth(v, sub.endpoint),
        'Content-Encoding': 'aes128gcm',
        'Content-Type': 'application/octet-stream',
        TTL: String(Math.max(60, Math.min(4 * 86400, Math.round(ttlSec)))),
        Urgency: 'high',
      },
      body,
    });
    await r.body?.cancel();
    return r.status;
  } catch (_e) {
    return 0;
  }
}

/** Push services Client Book will talk to. Anything else is refused, so the service can't be pointed at other sites. */
export function knownPushHost(endpoint: string): boolean {
  try {
    const u = new URL(endpoint);
    if (u.protocol !== 'https:') return false;
    const h = u.hostname;
    return /(^|\.)push\.apple\.com$/.test(h) || h === 'fcm.googleapis.com' || h === 'android.googleapis.com' ||
      /(^|\.)push\.services\.mozilla\.com$/.test(h) || /(^|\.)notify\.windows\.com$/.test(h);
  } catch (_e) {
    return false;
  }
}
