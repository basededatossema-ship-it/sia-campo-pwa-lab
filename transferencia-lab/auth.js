'use strict';
(function(root){
 const API='https://sia-campo-auth-lab.onrender.com';
 const CLIENT='840051754645-htog4pbcjjmclmesp65feog0vtppgd6q.apps.googleusercontent.com';
 const NONCE=/^[A-Za-z0-9_-]{43}$/;
 function createAuth({fetcher=globalThis.fetch,now=Date.now,online=()=>navigator.onLine,timeout=120000}={}){
  let phase='idle',nonce=null,deadline=0,epoch=0,controller=null,subject=null;
  async function post(path,body){
   if(!online())throw Error('SIN_CONEXION');
   const c=new AbortController();controller=c;const timer=setTimeout(()=>c.abort(),timeout);
   try{const r=await fetcher(API+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'omit',cache:'no-store',redirect:'error',signal:c.signal});
    if(r.status===429||r.status===503)throw Error('SERVIDOR_OCUPADO');
    if(r.status===401||r.status===403)throw Error('IDENTIDAD_NO_CONFIRMADA');
    if(!r.ok)throw Error('SERVIDOR_NO_DISPONIBLE');
    return await r.json();
   }catch(e){if(c.signal.aborted)throw Error('SOLICITUD_CANCELADA_O_SIN_RESPUESTA');throw e;}
   finally{clearTimeout(timer);if(controller===c)controller=null;}
  }
  function reset(){epoch++;controller?.abort();controller=null;phase='idle';nonce=null;deadline=0;subject=null;}
  async function prepare(){
   if(phase!=='idle')throw Error('REINICIO_REQUERIDO');
   const id=++epoch;phase='preparing';
   try{const r=await post('/challenge',{});if(id!==epoch)throw Error('SOLICITUD_CANCELADA');
    if(typeof r?.nonce!=='string'||!NONCE.test(r.nonce)||r.expiresIn!==300)throw Error('DESAFIO_INVALIDO');
    nonce=r.nonce;deadline=now()+285000;phase='ready';return nonce;
   }catch(e){if(id===epoch){phase='failed';nonce=null;}throw e;}
  }
  async function confirm(credential){
   if(phase!=='ready')throw Error('DESAFIO_NO_DISPONIBLE');
   const id=epoch,n=nonce;nonce=null;phase='confirming';
   try{if(now()>=deadline)throw Error('DESAFIO_VENCIDO');if(typeof credential!=='string'||!credential.length||credential.length>16384)throw Error('TOKEN_INVALIDO');
    const r=await post('/confirm',{credential,nonce:n});if(id!==epoch)throw Error('SOLICITUD_CANCELADA');
    if(r?.ok!==true||r.provider!=='google'||typeof r.sub!=='string'||!/^\d{1,255}$/.test(r.sub))throw Error('IDENTIDAD_NO_CONFIRMADA');
    subject=r.sub;phase='verified';return subject;
   }catch(e){if(id===epoch){phase='failed';subject=null;}throw e;}
  }
  return {prepare,confirm,reset,get phase(){return phase;},get subject(){return subject;}};
 }
 const api={createAuth,CLIENT,API};if(typeof module!=='undefined'&&module.exports)module.exports=api;else root.SIAAuth=Object.freeze(api);
})(globalThis);
