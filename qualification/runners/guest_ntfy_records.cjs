'use strict';
// Exclusive host records in the new case's private ntfy subdirectory. There is
// no remove, overwrite, recovery resume or caller-selectable output name/path.
const fs=require('node:fs'), path=require('node:path');
const {need}=require('./guest_ntfy_oracle.cjs');
const C=fs.constants;
const names=new Set(['ntfy-publish.intent','source-oracle.json',...['install','reboot','restore'].flatMap(
    p=>[p+'.intent.json',p+'.witness.json'])]);
function at(root,name,action){
    need(names.has(name) && path.resolve(root)===root && fs.realpathSync(root)===root,'records-directory');
    const dir=fs.openSync(root,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
    try {
        const st=fs.fstatSync(dir); need(st.uid===process.getuid() && (st.mode&0o7777)===0o700,'records-directory');
        return action(`/proc/self/fd/${dir}/${name}`,dir);
    }finally{fs.closeSync(dir);}
}
function requireEmpty(root){
    at(root,'install.intent.json',(_file,dir)=>need(fs.readdirSync(`/proc/self/fd/${dir}`).length===0,'new-records-required'));
}
function save(root,name,value){
    const raw=JSON.stringify(value); need(Buffer.byteLength(raw)<=8192,'record-limit');
    at(root,name,(file,dir)=>{
        const fd=fs.openSync(file,C.O_WRONLY|C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW,0o600);
        try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
        fs.fsyncSync(dir);
    });
}
function read(root,name){
    return at(root,name,file=>{
        const fd=fs.openSync(file,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
        try{
            const s=fs.fstatSync(fd);
            need(s.isFile() && s.nlink===1 && s.uid===process.getuid() && (s.mode&0o7777)===0o600 && s.size>0 && s.size<=8192,'private-record');
            const b=Buffer.alloc(s.size);need(fs.readSync(fd,b)===b.length && fs.readSync(fd,Buffer.alloc(1))===0,'record-size');
            const value=JSON.parse(b.toString('utf8'));need(JSON.stringify(value)===b.toString('utf8'),'noncanonical-record');return value;
        }finally{fs.closeSync(fd);}
    });
}
module.exports={save,read,requireEmpty};
