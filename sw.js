// 알림 표시 전용. 이름과 대화 내용은 넣지 않음
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => e.waitUntil((async () => {
  await self.registration.showNotification('study note', {body:'새 노트가 있어요', tag:'note', icon:'icon.png'});
  const open = await self.clients.matchAll({type:'window', includeUncontrolled:true});
  if (open.some(c => c.visibilityState === 'visible')) (await self.registration.getNotifications({tag:'note'})).forEach(n => n.close());
})()));
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil((async () => {
    const [c] = await self.clients.matchAll({type:'window', includeUncontrolled:true});
    return c ? c.focus() : self.clients.openWindow('./');
  })());
});
