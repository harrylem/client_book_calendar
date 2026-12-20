/* Client Book service worker: shows appointment reminders sent by the reminder service.
   It has no fetch handler, so it never changes how the page loads or what is cached. */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) { d = { body: e.data ? e.data.text() : '' }; }
  const title = d.title || 'Client book';
  // Every push must show a notification: iPhones stop delivering to apps that skip one.
  e.waitUntil(self.registration.showNotification(title, {
    body: d.body || '',
    tag: d.tag || undefined,
    icon: 'icon-192.png',
    badge: 'icon-192.png',
    timestamp: d.ts || Date.now(),
    data: { url: d.url || './', day: d.day || '' }
  }));
});

self.addEventListener('notificationclick', e => {
  e.notification.close();
  const data = e.notification.data || {};
  const url = new URL(data.url || './', self.registration.scope).href;
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) {
      if (c.url.startsWith(self.registration.scope) && 'focus' in c) {
        c.postMessage({ type: 'open-day', day: data.day || '' });
        return c.focus();
      }
    }
    return self.clients.openWindow(url);
  })());
});
