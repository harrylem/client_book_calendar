-- Run once after deploying the function. Replace FUNCTION_URL with the deployed function's address.
create extension if not exists pg_cron;
create extension if not exists pg_net with schema extensions;

-- Every minute: if a reminder is due, ask the function to send it.
select cron.schedule('client-book-send', '* * * * *', $job$
  select net.http_post(
    url := 'FUNCTION_URL',
    body := '{"action":"send"}'::jsonb,
    headers := '{"Content-Type":"application/json"}'::jsonb,
    timeout_milliseconds := 25000)
  where exists (
    select 1 from public.cbp_reminders
    where sent_at is null and send_at <= now() and appt_at > now())
$job$);

-- Every night: forget delivered reminders after 3 days, and devices unused for 120 days.
select cron.schedule('client-book-cleanup', '17 3 * * *', $job$
  delete from public.cbp_reminders
  where (sent_at is not null and sent_at < now() - interval '3 days')
     or (sent_at is null and appt_at < now() - interval '1 day');
  delete from public.cbp_devices where seen_at < now() - interval '120 days';
$job$);
