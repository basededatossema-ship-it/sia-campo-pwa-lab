'use strict';
(()=>{
 const $=id=>document.getElementById(id), auth=SIAAuth.createAuth();
 let generation=0, started=false, timer=null;
 const status=s=>$('status').textContent=s;
 const messages={SIN_CONEXION:'Sin conexión. Conéctate a internet y reinicia la prueba.',SERVIDOR_OCUPADO:'Servidor ocupado temporalmente. Reinicia la prueba más tarde.',IDENTIDAD_NO_CONFIRMADA:'El servidor no confirmó la identidad. Revisa la cuenta autorizada y reinicia la prueba.',DESAFIO_VENCIDO:'El desafío venció. Reinicia la prueba.',DESAFIO_INVALIDO:'Respuesta de desafío inválida. Reinicia la prueba.',SOLICITUD_CANCELADA_O_SIN_RESPUESTA:'No se obtuvo respuesta a tiempo. Reinicia la prueba.',GIS_NO_DISPONIBLE:'No se pudo cargar Google Identity Services. Reinicia la prueba.'};
 function network(){$('network').textContent=navigator.onLine?'Conexión indicada: disponible':'Sin conexión · la autenticación Google no está disponible.';$('start').disabled=started||!navigator.onLine;}
 function clear(){generation++;auth.reset();clearTimeout(timer);$('google-button').replaceChildren();$('subject').textContent='';$('result').hidden=true;}
 function fail(e){clear();status(messages[e?.message]||'No se completó la verificación. Revisa la conexión y reinicia la prueba.');$('reset').hidden=false;}
 function loadGIS(){return new Promise((resolve,reject)=>{
  if(globalThis.google?.accounts?.id){resolve(google.accounts.id);return;}
  const script=document.createElement('script');let done=false;
  const finish=(fn,value)=>{if(done)return;done=true;clearTimeout(limit);script.onload=null;script.onerror=null;fn(value);};
  const limit=setTimeout(()=>{script.remove();finish(reject,Error('GIS_NO_DISPONIBLE'));},30000);
  script.src='https://accounts.google.com/gsi/client';script.async=true;
  script.onload=()=>globalThis.google?.accounts?.id?finish(resolve,google.accounts.id):finish(reject,Error('GIS_NO_DISPONIBLE'));
  script.onerror=()=>finish(reject,Error('GIS_NO_DISPONIBLE'));document.head.append(script);
 });}
 $('start').addEventListener('click',async()=>{
  if(started||!navigator.onLine)return;started=true;network();$('reset').hidden=false;const run=++generation;
  try{status('Cargando acceso Google…');const gis=await loadGIS();if(run!==generation)return;
   status('Solicitando desafío al servidor. La instancia gratuita puede tardar en reactivarse…');const nonce=await auth.prepare();if(run!==generation)return;
   gis.initialize({client_id:SIAAuth.CLIENT,nonce,ux_mode:'popup',auto_select:false,callback:async response=>{
    if(run!==generation||auth.phase!=='ready')return;clearTimeout(timer);$('google-button').replaceChildren();status('Verificando identidad en servidor…');
    try{const sub=await auth.confirm(response?.credential);if(run!==generation)return;$('subject').textContent=sub;$('result').hidden=false;status('Identidad confirmada por Render.');}
    catch(e){if(run===generation)fail(e);}
   }});
   gis.renderButton($('google-button'),{type:'standard',theme:'outline',size:'large',text:'signin_with',locale:'es'});
   status('Selecciona tu cuenta Google autorizada. El desafío dura hasta cinco minutos.');
   timer=setTimeout(()=>{if(run===generation&&auth.phase==='ready')fail(Error('DESAFIO_VENCIDO'));},285000);
  }catch(e){if(run===generation)fail(e);}
 });
 $('reset').addEventListener('click',()=>{clear();location.reload();});
 window.addEventListener('online',network);window.addEventListener('offline',network);
 window.addEventListener('pagehide',()=>{clear();status('Prueba cerrada. Reinicia para verificar nuevamente.');$('reset').hidden=false;});
 window.addEventListener('pageshow',e=>{if(e.persisted){clear();started=true;network();$('reset').hidden=false;status('Prueba cerrada. Reinicia para verificar nuevamente.');}});
 network();status('Pulsa Preparar acceso Google para comenzar.');
 if('serviceWorker' in navigator){const update=()=>{$('worker').textContent=navigator.serviceWorker.controller?.scriptURL===new URL('./sw.js',location.href).href?'Service Worker de identidad controla la página · solo interfaz local':'Service Worker de identidad aún sin control de la página.';};navigator.serviceWorker.addEventListener('controllerchange',update);navigator.serviceWorker.register('./sw.js',{scope:'./'}).then(update).catch(()=>{$('worker').textContent='No se pudo preparar la interfaz offline.';});}else $('worker').textContent='Service Worker no disponible.';
})();
