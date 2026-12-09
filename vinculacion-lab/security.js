'use strict';
// EXP 0.4: owner is authenticated inside the encrypted verifier; no token persistence.
const Vault = (() => {
 const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true});
 const random=n=>crypto.getRandomValues(new Uint8Array(n));
 const iterations=600000;
 function validSecret(s){if(typeof s!=='string'||s.length<16||s.length>256)throw Error('Usa una frase de acceso de 16 a 256 caracteres.');}
 async function derive(secret,salt){validSecret(secret);if(!(salt instanceof Uint8Array)||salt.length!==16)throw Error('Configuración inválida');const base=await crypto.subtle.importKey('raw',enc.encode(secret),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
 async function seal(key,id,plain){const iv=random(12);const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode('SIA-M09B04B04-v2:'+id),tagLength:128},key,plain);return {iv,data};}
 async function open(key,id,box){if(!(box?.iv instanceof Uint8Array)||box.iv.length!==12||!(box.data instanceof ArrayBuffer))throw Error('Registro cifrado inválido');return crypto.subtle.decrypt({name:'AES-GCM',iv:box.iv,additionalData:enc.encode('SIA-M09B04B04-v2:'+id),tagLength:128},key,box.data);}
 const validSubject=s=>typeof s==='string'&&/^\d{1,255}$/.test(s);
 const validVault=s=>typeof s==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(s);
 function access(config,online,subject){
  if(online){if(!validSubject(subject))throw Error('IDENTIDAD_REQUERIDA');return subject;}
  if(!config)throw Error('PRIMER_ACCESO_REQUIERE_INTERNET');
  return null;
 }
 async function setup(secret,subject){if(!validSubject(subject))throw Error('IDENTIDAD_REQUERIDA');const salt=random(16),vaultId=crypto.randomUUID(),key=await derive(secret,salt),check=await seal(key,vaultId+':verifier',enc.encode(JSON.stringify({provider:'google',sub:subject,vaultId})));return {key,vaultId,config:{id:'config',version:2,salt,iterations,vaultId,check}};}
 async function unlock(secret,config,expected){if(config?.version!==2||config.iterations!==iterations||!validVault(config.vaultId))throw Error('Configuración incompatible');if(expected!==null&&!validSubject(expected))throw Error('IDENTIDAD_REQUERIDA');const key=await derive(secret,config.salt);let owner;try{owner=JSON.parse(dec.decode(await open(key,config.vaultId+':verifier',config.check)));if(owner.provider!=='google'||!validSubject(owner.sub)||owner.vaultId!==config.vaultId)throw Error();}catch{throw Error('Frase incorrecta o configuración dañada.');}if(expected!==null&&owner.sub!==expected)throw Error('TITULAR_NO_COINCIDE');return {key,vaultId:config.vaultId};}
 async function encryptRecord(key,vaultId,id,meta,bytes){if(!(bytes instanceof ArrayBuffer)||bytes.byteLength>5242880)throw Error('Imagen inválida');const m=enc.encode(JSON.stringify(meta));if(m.length>16384)throw Error('Metadatos demasiado extensos');const b=new Uint8Array(4+m.length+bytes.byteLength);new DataView(b.buffer).setUint32(0,m.length);b.set(m,4);b.set(new Uint8Array(bytes),4+m.length);return {id,...await seal(key,vaultId+':record:'+id,b)};}
 async function decryptRecord(key,vaultId,row){const b=await open(key,vaultId+':record:'+row.id,row);if(b.byteLength<4)throw Error('Registro inválido');const n=new DataView(b).getUint32(0);if(n>16384||n>b.byteLength-4||b.byteLength-4-n>5242880)throw Error('Registro inválido');return {meta:JSON.parse(dec.decode(b.slice(4,4+n))),bytes:b.slice(4+n)};}
 return {access,setup,unlock,encryptRecord,decryptRecord};
})();
if(typeof module!=='undefined')module.exports=Vault;
