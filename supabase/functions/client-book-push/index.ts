// Client Book reminder service.
// The app sends each device's upcoming reminders here; a database job calls `send` every minute
// when one is due, and this function delivers it as a Web Push notification.
//
// Actions (POST JSON): register, sync, test, unregister (called by the app), send (called by the job).
// Signing key: Vault secret 'cbp_vapid_private_jwk' (or the VAPID_PRIVATE_JWK function secret). Optional: VAPID_SUBJECT.
import { createClient } from 'npm:@supabase/supabase-js@2';
import { knownPushHost, loadVapid, sendPush, unb64u, type Vapid } from './webpush.ts';

const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, {
  auth: { persistSession: false, autoRefreshToken: false },
});
const SUBJECT = Deno.env.get('VAPID_SUBJECT') ?? 'https://harrylem.github.io/client_book_calendar/';
const MAX_DEVICES = 500, MAX_ITEMS = 1500;

// The signing key comes from the VAPID_PRIVATE_JWK secret if set, otherwise from the project's Vault.
let vapid: Promise<Vapid> | null = null;
async function readVapid(): Promise<Vapid> {
  let raw = Deno.env.get('VAPID_PRIVATE_JWK');
  if (!raw) {
    const { data, error } = await db.rpc('cbp_vapid_key');
    if (error || !data) throw new Error('VAPID key missing');
    raw = data as string;
  }
  return loadVapid(JSON.parse(raw), SUBJECT);
}
const getVapid = () => vapid ??= readVapid().catch((e) => { vapid = null; throw e; });

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'content-type, authorization, apikey, x-client-info',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });
const fail = (status: number, error: string) => json({ error }, status);

const str = (v: unknown, max: number) => typeof v === 'string' ? v.slice(0, max) : '';
async function sha256(s: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
  return [...h].map((x) => x.toString(16).padStart(2, '0')).join('');
}
function newSecret(): string {
  return [...crypto.getRandomValues(new Uint8Array(24))].map((x) => x.toString(16).padStart(2, '0')).join('');
}
function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Device = { id: string; endpoint: string; p256dh: string; auth: string };

async function device(id: unknown, secret: unknown): Promise<Device | null> {
  if (typeof id !== 'string' || !UUID.test(id) || typeof secret !== 'string' || secret.length < 20) return null;
  const { data } = await db.from('cbp_devices').select('id, secret_hash, endpoint, p256dh, auth').eq('id', id).maybeSingle();
  if (!data || !sameText(data.secret_hash, await sha256(secret))) return null;
  return data;
}

function validSub(s: any): s is { endpoint: string; keys: { p256dh: string; auth: string } } {
  try {
    return !!s && typeof s.endpoint === 'string' && s.endpoint.length < 1200 && knownPushHost(s.endpoint) &&
      unb64u(s.keys.p256dh).length === 65 && unb64u(s.keys.auth).length === 16;
  } catch (_e) {
    return false;
  }
}

async function register(b: any) {
  if (!validSub(b.sub)) return fail(400, 'bad subscription');
  const row = { endpoint: b.sub.endpoint, p256dh: b.sub.keys.p256dh, auth: b.sub.keys.auth, seen_at: new Date().toISOString() };
  const known = await device(b.id, b.secret);
  let id: string, secret: string;
  if (known) {
    id = known.id; secret = b.secret;
    const { error } = await db.from('cbp_devices').update(row).eq('id', id);
    if (error) return fail(500, 'save failed');
  } else {
    const { count } = await db.from('cbp_devices').select('id', { count: 'exact', head: true });
    if ((count ?? 0) >= MAX_DEVICES) return fail(503, 'service full');
    secret = newSecret();
    const { data, error } = await db.from('cbp_devices').insert({ ...row, secret_hash: await sha256(secret) }).select('id').single();
    if (error || !data) return fail(500, 'save failed');
    id = data.id;
  }
  // One device row per subscription: drop older rows that used the same endpoint.
  await db.from('cbp_devices').delete().eq('endpoint', row.endpoint).neq('id', id);
  return json({ id, secret });
}

const ISO = (v: unknown) => typeof v === 'string' && v.length <= 40 && !Number.isNaN(Date.parse(v));

async function sync(b: any) {
  const d = await device(b.id, b.secret);
  if (!d) return fail(401, 'unknown device');
  if (!Array.isArray(b.items) || b.items.length > MAX_ITEMS) return fail(400, 'bad items');
  const items = b.items.filter((i: any) => i && ISO(i.at) && ISO(i.appt)).map((i: any) => ({
    at: new Date(i.at).toISOString(),
    appt: new Date(i.appt).toISOString(),
    title: str(i.title, 120),
    body: str(i.body, 200),
    tag: str(i.tag, 80),
    url: /^\.\/(\?day=\d{4}-\d\d-\d\d)?$/.test(i.url) ? i.url : './',
    day: /^\d{4}-\d\d-\d\d$/.test(i.day) ? i.day : '',
  }));
  const { data, error } = await db.rpc('cbp_sync', { p_device: d.id, p_items: items });
  if (error) return fail(500, 'save failed');
  return json({ count: data ?? 0 });
}

async function test(b: any) {
  const d = await device(b.id, b.secret);
  if (!d) return fail(401, 'unknown device');
  const status = await sendPush(await getVapid(), d, {
    title: str(b.title, 120) || 'Client book',
    body: str(b.body, 200),
    tag: 'test',
    url: './',
    ts: Date.now(),
  }, 600);
  if (status === 404 || status === 410) {
    await db.from('cbp_devices').delete().eq('id', d.id);
    return fail(410, 'subscription gone');
  }
  if (status < 200 || status >= 300) return fail(502, `push service said ${status}`);
  return json({ ok: true });
}

async function unregister(b: any) {
  const d = await device(b.id, b.secret);
  if (d) await db.from('cbp_devices').delete().eq('id', d.id);
  return json({ ok: true });
}

async function send() {
  const v = await getVapid();
  const { data: due, error } = await db.rpc('cbp_claim', { lim: 300 });
  if (error) return fail(500, 'claim failed');
  const rows = (due ?? []) as any[];
  const retry: number[] = [], gone = new Set<string>();
  let sent = 0;
  for (let i = 0; i < rows.length; i += 10) {
    await Promise.all(rows.slice(i, i + 10).map(async (r) => {
      if (gone.has(r.device_id)) return;
      const appt = Date.parse(r.appt_at);
      const status = await sendPush(v, r, { title: r.title, body: r.body, tag: r.tag, url: r.url, day: r.day, ts: appt },
        (appt - Date.now()) / 1000);
      if (status >= 200 && status < 300) sent++;
      else if (status === 404 || status === 410) gone.add(r.device_id);
      else if (status === 0 || status === 429 || status >= 500) retry.push(r.id);
      else console.error('push refused', status, new URL(r.endpoint).host);
    }));
  }
  if (retry.length) await db.from('cbp_reminders').update({ sent_at: null }).in('id', retry);
  if (gone.size) await db.from('cbp_devices').delete().in('id', [...gone]);
  return json({ due: rows.length, sent, retry: retry.length, gone: gone.size });
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
  if (req.method !== 'POST') return fail(405, 'POST only');
  let b: any;
  try {
    const text = await req.text();
    if (text.length > 600_000) return fail(413, 'too big');
    b = JSON.parse(text);
  } catch (_e) {
    return fail(400, 'bad json');
  }
  try {
    switch (b && b.action) {
      case 'register': return await register(b);
      case 'sync': return await sync(b);
      case 'test': return await test(b);
      case 'unregister': return await unregister(b);
      case 'send': return await send();
      default: return fail(400, 'unknown action');
    }
  } catch (e) {
    console.error(e);
    return fail(500, 'server error');
  }
});
