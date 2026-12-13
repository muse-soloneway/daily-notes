const http = require('http');
const crypto = require('crypto');
const net = require('net');

const PORT = process.env.PORT || 8080;
const UUID = (process.env.UUID || '00000000-0000-4000-8000-000000000000').replace(/-/g, '').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/vless';

function acceptKey(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function encodeFrame(payload) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.from([0x82, len]); }
  else if (len < 65536) { head = Buffer.alloc(4); head[0]=0x82; head[1]=126; head.writeUInt16BE(len,2); }
  else { head = Buffer.alloc(10); head[0]=0x82; head[1]=127; head.writeBigUInt64BE(BigInt(len),2); }
  return Buffer.concat([head, payload]);
}
class FrameParser {
  constructor(onMessage) { this.buf = Buffer.alloc(0); this.onMessage = onMessage; this.fragments=[]; }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (true) {
      if (this.buf.length < 2) return;
      const b0=this.buf[0], b1=this.buf[1];
      const fin=(b0&0x80)!==0, op=b0&0x0f, masked=(b1&0x80)!==0;
      let len=b1&0x7f, off=2;
      if (len===126) { if(this.buf.length<off+2) return; len=this.buf.readUInt16BE(off); off+=2; }
      else if (len===127) { if(this.buf.length<off+8) return; len=Number(this.buf.readBigUInt64BE(off)); off+=8; }
      let mask=null;
      if (masked) { if(this.buf.length<off+4) return; mask=this.buf.subarray(off,off+4); off+=4; }
      if (this.buf.length < off+len) return;
      let payload=Buffer.from(this.buf.subarray(off,off+len));
      this.buf=this.buf.subarray(off+len);
      if (mask) for(let i=0;i<payload.length;i++) payload[i]^=mask[i%4];
      if (op===8) { this.onMessage(null); return; }
      if (op===9 || op===10) continue;
      this.fragments.push(payload);
      if (fin) { const msg=Buffer.concat(this.fragments); this.fragments=[]; this.onMessage(msg); }
    }
  }
}
function parseVless(buf) {
  if (buf.length < 18) return null;
  if (buf[0] !== 0) throw new Error('bad version');
  const uuid = buf.subarray(1,17).toString('hex');
  if (uuid !== UUID) throw new Error('bad uuid');
  let off = 17;
  const addonLen = buf[off++];
  off += addonLen;
  if (buf.length < off + 4) return null;
  const cmd = buf[off++];
  if (cmd !== 1) throw new Error('only tcp');
  const port = buf.readUInt16BE(off); off += 2;
  const type = buf[off++];
  let host;
  if (type === 1) { host = [...buf.subarray(off,off+4)].join('.'); off += 4; }
  else if (type === 2) { const n=buf[off++]; host=buf.subarray(off,off+n).toString(); off += n; }
  else if (type === 3) { const parts=[]; for(let i=0;i<16;i+=2) parts.push(buf.readUInt16BE(off+i).toString(16)); host=parts.join(':'); off += 16; }
  else throw new Error('bad addr type');
  return { host, port, rest: buf.subarray(off) };
}
const server = http.createServer((req,res)=>{ res.writeHead(200, {'content-type':'application/json'}); res.end(JSON.stringify({status:'ok',service:'daily-notes',version:'1.0.0'})); });
server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== WS_PATH || !req.headers['sec-websocket-key']) { socket.destroy(); return; }
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+acceptKey(req.headers['sec-websocket-key'])+'\r\n\r\n');
  let target=null, headerBuf=Buffer.alloc(0), headerDone=false;
  const parser = new FrameParser((msg)=>{
    if (msg===null) { socket.destroy(); if(target) target.destroy(); return; }
    if (!headerDone) {
      headerBuf = Buffer.concat([headerBuf, msg]);
      let parsed;
      try { parsed = parseVless(headerBuf); } catch(e) { console.error('parse error', e.message); socket.destroy(); return; }
      if (!parsed) return;
      headerDone = true;
      target = net.connect(parsed.port, parsed.host, ()=>{
        socket.write(encodeFrame(Buffer.from([0,0])));
        if (parsed.rest.length) target.write(parsed.rest);
      });
      target.on('data', d=>{ if(!socket.destroyed) socket.write(encodeFrame(d)); });
      target.on('error', e=>{ console.error('target error', e.message); socket.destroy(); });
      target.on('close', ()=>socket.destroy());
    } else if (target) target.write(msg);
  });
  socket.on('data', d=>parser.push(d));
  socket.on('error', ()=>{ if(target) target.destroy(); });
});
server.listen(PORT, ()=>console.log('listening', PORT));
