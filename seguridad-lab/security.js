'use strict';
// Local experimental vault. No Google identity or server authorization.
const Vault = (() => {
 const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true});
 const random=n=>crypto.getRandomValues(new Uint8Array(n));
 const iterations=600000;
 function validSecret(s){if(typeof s!=='string'||s.length<16||s.length>256)throw Error('Usa una frase de acceso de 16 a 256 caracteres.');}
 async function derive(secret,salt){validSecret(secret);if(!(salt instanceof Uint8Array)||salt.length!==16)throw Error('Configuración inválida');const base=await crypto.subtle.importKey('raw',enc.encode(secret),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
 async function seal(key,id,plain){const iv=random(12);const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode('SIA-M09B04-v1:'+id),tagLength:128},key,plain);return {iv,data};}
 async function open(key,id,box){if(!(box?.iv instanceof Uint8Array)||box.iv.length!==12||!(box.data instanceof ArrayBuffer))throw Error('Registro cifrado inválido');return crypto.subtle.decrypt({name:'AES-GCM',iv:box.iv,additionalData:enc.encode('SIA-M09B04-v1:'+id),tagLength:128},key,box.data);}
 async function setup(secret){const salt=random(16),key=await derive(secret,salt),check=await seal(key,'verifier',enc.encode('SIA vault check v1'));return {key,config:{id:'config',version:1,salt,iterations,check}};}
 async function unlock(secret,config){if(config?.version!==1||config.iterations!==iterations)throw Error('Configuración incompatible');const key=await derive(secret,config.salt);try{if(dec.decode(await open(key,'verifier',config.check))!=='SIA vault check v1')throw Error();}catch{throw Error('Frase incorrecta o configuración dañada.');}return key;}
 async function encryptRecord(key,id,meta,bytes){if(!(bytes instanceof ArrayBuffer)||bytes.byteLength>5242880)throw Error('Imagen inválida');const m=enc.encode(JSON.stringify(meta));if(m.length>16384)throw Error('Metadatos demasiado extensos');const b=new Uint8Array(4+m.length+bytes.byteLength);new DataView(b.buffer).setUint32(0,m.length);b.set(m,4);b.set(new Uint8Array(bytes),4+m.length);return {id,...await seal(key,id,b)};}
 async function decryptRecord(key,row){const b=await open(key,row.id,row);if(b.byteLength<4)throw Error('Registro inválido');const n=new DataView(b).getUint32(0);if(n>16384||n>b.byteLength-4||b.byteLength-4-n>5242880)throw Error('Registro inválido');return {meta:JSON.parse(dec.decode(b.slice(4,4+n))),bytes:b.slice(4+n)};}
 return {setup,unlock,encryptRecord,decryptRecord};
})();
if(typeof module!=='undefined')module.exports=Vault;
