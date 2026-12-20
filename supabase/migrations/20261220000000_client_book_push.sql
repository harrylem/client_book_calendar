-- Client Book reminder service: devices that want reminders, and their upcoming reminders.
-- Only the edge function (service role) reads or writes these tables.

create table if not exists public.cbp_devices (
  id uuid primary key default gen_random_uuid(),
  secret_hash text not null,
  endpoint text not null,
  p256dh text not null,
  auth text not null,
  created_at timestamptz not null default now(),
  seen_at timestamptz not null default now()
);
create index if not exists cbp_devices_endpoint on public.cbp_devices (endpoint);

create table if not exists public.cbp_reminders (
  id bigint generated always as identity primary key,
  device_id uuid not null references public.cbp_devices (id) on delete cascade,
  send_at timestamptz not null,
  appt_at timestamptz not null,
  title text not null,
  body text not null,
  tag text not null,
  url text not null default './',
  day text not null default '',
  sent_at timestamptz
);
create index if not exists cbp_reminders_due on public.cbp_reminders (send_at) where sent_at is null;
create index if not exists cbp_reminders_device on public.cbp_reminders (device_id);

alter table public.cbp_devices enable row level security;
alter table public.cbp_reminders enable row level security;
revoke all on public.cbp_devices, public.cbp_reminders from anon, authenticated;

-- Replaces a device's unsent reminders with the list the app sent, skipping any already delivered.
create or replace function public.cbp_sync(p_device uuid, p_items jsonb)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare n integer;
begin
  delete from cbp_reminders where device_id = p_device and sent_at is null;
  insert into cbp_reminders (device_id, send_at, appt_at, title, body, tag, url, day)
  select p_device, (i->>'at')::timestamptz, (i->>'appt')::timestamptz,
         left(i->>'title', 120), left(i->>'body', 200), left(i->>'tag', 80),
         left(coalesce(i->>'url', './'), 200), left(coalesce(i->>'day', ''), 10)
  from jsonb_array_elements(p_items) as i
  where (i->>'at')::timestamptz > now() - interval '1 minute'
    and (i->>'appt')::timestamptz > now()
    and not exists (
      select 1 from cbp_reminders r
      where r.device_id = p_device and r.sent_at is not null
        and r.tag = left(i->>'tag', 80) and r.send_at = (i->>'at')::timestamptz);
  get diagnostics n = row_count;
  update cbp_devices set seen_at = now() where id = p_device;
  return n;
end
$$;

-- Marks due reminders as sent and returns them with their device's push address.
create or replace function public.cbp_claim(lim integer default 300)
returns table (id bigint, device_id uuid, title text, body text, tag text, url text, day text,
               appt_at timestamptz, endpoint text, p256dh text, auth text)
language sql
security definer
set search_path = public
as $$
  with due as (
    select r.id from cbp_reminders r
    where r.sent_at is null and r.send_at <= now() and r.appt_at > now()
    order by r.send_at
    limit lim
    for update skip locked
  ), upd as (
    update cbp_reminders r set sent_at = now() from due where r.id = due.id returning r.*
  )
  select upd.id, upd.device_id, upd.title, upd.body, upd.tag, upd.url, upd.day, upd.appt_at,
         d.endpoint, d.p256dh, d.auth
  from upd join cbp_devices d on d.id = upd.device_id;
$$;

-- The push signing key, kept in Vault as 'cbp_vapid_private_jwk'.
create or replace function public.cbp_vapid_key()
returns text
language sql
security definer
set search_path = public
as $$
  select decrypted_secret from vault.decrypted_secrets where name = 'cbp_vapid_private_jwk' limit 1;
$$;

revoke execute on function public.cbp_vapid_key() from public, anon, authenticated;
grant execute on function public.cbp_vapid_key() to service_role;
revoke execute on function public.cbp_sync(uuid, jsonb) from public, anon, authenticated;
revoke execute on function public.cbp_claim(integer) from public, anon, authenticated;
grant execute on function public.cbp_sync(uuid, jsonb) to service_role;
grant execute on function public.cbp_claim(integer) to service_role;
