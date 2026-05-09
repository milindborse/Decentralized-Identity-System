/* Service Worker for actionable security notifications */

self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('notificationclick', (event) => {
  const action = event.action;
  event.notification.close();

  event.waitUntil((async () => {
    const allClients = await self.clients.matchAll({
      type: 'window',
      includeUncontrolled: true
    });

    const focusOrOpen = async (url) => {
      for (const client of allClients) {
        // Prefer an existing focused dashboard tab
        if (client.url.includes('/dashboard')) {
          await client.focus();
          return client;
        }
      }
      return await self.clients.openWindow(url);
    };

    if (action === 'open_dashboard' || action === 'view_risks') {
      await focusOrOpen('/dashboard');
      return;
    }

    if (action === 'refresh_risks') {
      const client = await focusOrOpen('/dashboard');
      if (client) {
        client.postMessage({ type: 'refresh_risk_center' });
      }
      return;
    }

    if (action === 'acknowledge') {
      // Optional: could record acknowledgment in future
      const client = allClients[0];
      if (client) {
        client.postMessage({ type: 'acknowledged_alert' });
      }
      return;
    }

    // Default click behavior: open dashboard
    await focusOrOpen('/dashboard');
  })());
});
