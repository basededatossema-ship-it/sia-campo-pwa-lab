'use strict';
const CACHE='sia-pwa-m09b04c03-exp06';
const ASSETS=['./','./index.html','./style.css','./app.js','./security.js','./auth.js','./transfer.js','./manifest.webmanifest','./icon-192.png','./icon-512.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS))));
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url),scope=new URL(self.registration.scope);
 if(e.request.method!=='GET'||u.origin!==scope.origin||!u.pathname.startsWith(scope.pathname))return;
 if(e.request.mode==='navigate'&&[scope.pathname,scope.pathname+'index.html'].includes(u.pathname)){e.respondWith(caches.open(CACHE).then(c=>c.match('./index.html')).then(r=>r||fetch(e.request)));return;}
 if(ASSETS.some(a=>new URL(a,scope).href===u.href)){e.respondWith(caches.open(CACHE).then(c=>c.match(e.request)).then(r=>r||fetch(e.request)));}
});
