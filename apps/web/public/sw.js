// Grantbound Workforce Service Worker (Mobile PWA + Push Approval Notifications)
self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  const data = event.data ? event.data.json() : { title: 'Grantbound Approval Required', body: 'Open Workspace to review.' };
  event.waitUntil(
    self.registration.showNotification(data.title || 'Grantbound Approval Required', {
      body: data.body || 'Tap to approve, deny, or trigger Kill Switch.',
      tag: data.requestId || 'grantbound-approval',
      requireInteraction: true,
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(self.clients.openWindow('/'));
});
