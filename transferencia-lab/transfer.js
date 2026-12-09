'use strict';
(function(root){
 const MAX=2097152,hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join(''),hash=async x=>hex(await crypto.subtle.digest('SHA-256',x));
 const tokenOk=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
 async function buildPhoto(id,meta,bytes){
  if(!(bytes instanceof ArrayBuffer)||!bytes.byteLength||bytes.byteLength>MAX||!['image/jpeg','image/png'].includes(meta.mime))throw Error('Para transferir usa JPEG o PNG de hasta 2 MiB. El original local se conserva.');
  if(typeof meta.name!=='string'||!meta.name.length||meta.name.length>180||meta.name.trim()!==meta.name||/[\u0000-\u001f\u007f]/.test(meta.name)||typeof meta.desc!=='string'||!meta.desc.length||meta.desc.length>120||meta.desc.trim()!==meta.desc||/[\u0000-\u001f\u007f]/.test(meta.desc))throw Error('Nombre o descripción incompatibles con el envío.');
  const a=new Uint8Array(bytes),prefix=meta.mime==='image/png'?[137,80,78,71,13,10,26,10]:[255,216,255];if(a.length<prefix.length||prefix.some((v,i)=>a[i]!==v))throw Error('La cabecera no corresponde al formato declarado.');
  let binary='';for(let i=0;i<a.length;i+=16384)binary+=String.fromCharCode(...a.subarray(i,i+16384));
  const p={id,sha256:await hash(bytes),mime:meta.mime,size:bytes.byteLength,created:meta.created,name:meta.name,desc:meta.desc,base64:btoa(binary)};
  const digest=await hash(new TextEncoder().encode(JSON.stringify([p.id,p.sha256,p.mime,p.size,p.created,p.name,p.desc])));return {p,digest};
 }
 function createTransfer({loadGIS,receipt}){
  const $=id=>document.getElementById(id);let run=0,controller=null,timer=null,grant=null,deadline=0,selected=null;
  const msg=s=>$('transfer-msg').textContent=s;
  function cancel(reason=''){run++;controller?.abort();controller=null;clearTimeout(timer);grant=null;deadline=0;selected=null;$('transfer-google').replaceChildren();$('transfer-send').disabled=true;$('transfer-panel').hidden=true;msg(reason);}
  function stop(s){run++;controller?.abort();controller=null;clearTimeout(timer);grant=null;deadline=0;selected=null;$('transfer-google').replaceChildren();$('transfer-send').disabled=true;msg(s);}
  async function post(path,body){const c=new AbortController();controller=c;const t=setTimeout(()=>c.abort(),120000);try{const r=await fetch(SIAAuth.API+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),cache:'no-store',credentials:'omit',redirect:'error',signal:c.signal});if(!r.ok)throw Error('HTTP '+r.status);return await r.json();}finally{clearTimeout(t);if(controller===c)controller=null;}}
  async function prepare(id,meta,bytes,owner,context){
   cancel();$('transfer-panel').hidden=false;$('transfer-panel').scrollIntoView({block:'nearest'});if(!navigator.onLine||!owner)return stop('Se requiere una apertura online con titular verificado.');const e=run;msg('Calculando integridad y preparando autorización Google…');
   try{const data=await buildPhoto(id,meta,bytes);if(e!==run)return;selected={...data,owner,context};const g=await loadGIS();if(e!==run)return;const c=await post('/photo/challenge',{});if(e!==run)return;if(!tokenOk(c?.nonce)||c.expiresIn!==300)throw Error('Desafío inválido');let used=false;
    g.initialize({client_id:SIAAuth.CLIENT,nonce:c.nonce,ux_mode:'popup',auto_select:false,callback:async r=>{if(e!==run||used)return;used=true;clearTimeout(timer);$('transfer-google').replaceChildren();try{msg('Verificando titular y autorizando esta evidencia…');const a=await post('/photo/confirm',{credential:r?.credential,nonce:c.nonce,digest:data.digest});if(e!==run)return;if(a?.ok!==true||!tokenOk(a.grant)||a.expiresIn!==120||a.operation!=='upload'||a.sub!==owner)throw Error('Identidad o permiso no coincidente');grant=a.grant;deadline=Date.now()+110000;$('transfer-send').disabled=false;msg('Autorización concedida para esta fotografía. Pulsa Enviar fotografía.');timer=setTimeout(()=>{if(e===run)stop('Autorización local vencida. Prepara nuevamente la transferencia.');},110000);}catch{if(e===run)stop('No se confirmó la autorización. El registro local permanece.');}}});
    g.renderButton($('transfer-google'),{type:'standard',theme:'outline',size:'large',text:'signin_with',locale:'es'});msg('Selecciona la cuenta titular autorizada.');timer=setTimeout(()=>{if(e===run)stop('Desafío vencido. Prepara nuevamente la transferencia.');},285000);
   }catch(err){if(e===run)stop('No se preparó la transferencia: '+err.message);}
  }
  $('transfer-send').onclick=async()=>{if(!grant||!selected||!navigator.onLine||Date.now()>=deadline)return stop('Autorización no disponible. Prepara una nueva.');const e=run,s=selected,t=grant;grant=null;clearTimeout(timer);$('transfer-send').disabled=true;msg('Enviando original y verificando almacenamiento remoto…');
   try{const r=await post('/photo/upload',{grant:t,photo:s.p});if(e!==run)return;if(r?.ok!==true||r.id!==s.p.id||r.sha256!==s.p.sha256||typeof r.reused!=='boolean')throw Error('Respuesta no confirmada');selected=null;msg(r.reused?'Evidencia confirmada sin duplicar.':'Fotografía y metadatos confirmados.');try{await receipt(s.context,r);if(e===run)msg((r.reused?'Evidencia confirmada sin duplicar.':'Fotografía y metadatos confirmados.')+' Original local conservado.');}catch{if(e===run)msg('Almacenamiento remoto confirmado; no se pudo guardar la confirmación local. El original permanece.');}}
   catch{if(e===run)stop('Transferencia no confirmada. El original local permanece; puedes reintentar con una nueva autorización.');}};
  $('transfer-cancel').onclick=()=>cancel();return {prepare,cancel};
 }
 const api={buildPhoto,createTransfer,MAX};if(typeof module!=='undefined')module.exports=api;else root.SIATransfer=Object.freeze(api);
})(globalThis);
