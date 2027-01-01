#!/usr/bin/env node
/* Hekim ziyaret takibi — GitHub'daki salt okunur kopyayı üretir. Bağımlılığı yoktur (Node 18+).

   node tools/yenile.mjs veri --doctors <dosya…> --plans <dosya…> --config <dosya…>
       Veritabanı dökümlerinden data.enc dosyasını yazar. Dökümler satır başına bir JSON nesnesidir
       ({ id, data, … }); { id: veri } biçiminde tek bir JSON nesnesi de kabul edilir.
       Hekimlerin saha notları ve ziyaret notları kopyaya alınmaz.
   node tools/yenile.mjs sayfa <uygulama index.html>
       Claude'daki sayfanın kopyasından depodaki index.html dosyasını üretir (snap.js eklenir).
   node tools/yenile.mjs anahtar [--degistir]
       Yeni bir anahtar çifti üretir: açık anahtarı tools/acik-anahtar.json dosyasına yazar,
       bağlantıya eklenecek özel anahtarı yalnızca ekrana basar. Anahtar zaten varsa --degistir ister;
       değiştirilince eski bağlantılar yeni verileri açamaz. */
import fs from 'node:fs';
import path from 'node:path';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const { subtle } = webcrypto;
const KOK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ACIK = path.join(KOK, 'tools', 'acik-anahtar.json');
const AYAR = path.join(KOK, 'tools', 'ayar.json');
const EGRI = { name: 'ECDH', namedCurve: 'P-256' };
const b64 = u => Buffer.from(u).toString('base64');
const dur = m => { console.error('HATA: ' + m); process.exit(1); };

function dokumOku(dosyalar) {
  const cikti = {};
  for (const dosya of dosyalar) {
    const metin = fs.readFileSync(dosya, 'utf8').trim();
    if (!metin) continue;
    let tek = null;
    try { tek = JSON.parse(metin); } catch (e) { /* satır satır denenecek */ }
    if (tek && typeof tek === 'object' && !Array.isArray(tek) && !('data' in tek && 'id' in tek)) {
      for (const [id, v] of Object.entries(tek)) cikti[id] = v && typeof v === 'object' && v.data && typeof v.data === 'object' && !('ad' in v) ? v.data : v;
      continue;
    }
    for (const satir of metin.split('\n')) {
      if (!satir.trim()) continue;
      let o;
      try { o = JSON.parse(satir); } catch (e) { dur(path.basename(dosya) + ' içinde JSON olmayan bir satır var.'); }
      if (!o || typeof o.id !== 'string' || !o.data || typeof o.data !== 'object') dur(path.basename(dosya) + ' içinde id/data alanı olmayan bir satır var.');
      cikti[o.id] = o.data;
    }
  }
  return cikti;
}
function hekimSadelestir(d) {                     // notlar kopyaya alınmaz
  const c = { ...d };
  delete c.not;
  if (c.z && typeof c.z === 'object') {
    const z = {};
    for (const [gun, kayit] of Object.entries(c.z)) {
      if (kayit && typeof kayit === 'object') z[gun] = { at: typeof kayit.at === 'number' ? kayit.at : 0 };
      else if (kayit === true) z[gun] = { at: 0 };
    }
    c.z = z;
  }
  return c;
}
async function sifrele(duzMetin) {
  if (!fs.existsSync(ACIK)) dur('tools/acik-anahtar.json yok; önce "anahtar" komutunu çalıştırın.');
  const rpk = JSON.parse(fs.readFileSync(ACIK, 'utf8'));
  const alici = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: rpk.x, y: rpk.y, ext: true }, EGRI, false, []);
  const gecici = await subtle.generateKey(EGRI, true, ['deriveBits']);
  const ortak = await subtle.deriveBits({ name: 'ECDH', public: alici }, gecici.privateKey, 256);
  const hk = await subtle.importKey('raw', ortak, 'HKDF', false, ['deriveKey']);
  const salt = webcrypto.getRandomValues(new Uint8Array(16)), iv = webcrypto.getRandomValues(new Uint8Array(12));
  const aes = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('hzt-snap-v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, aes, new TextEncoder().encode(duzMetin));
  const epk = await subtle.exportKey('jwk', gecici.publicKey);
  return { v: 1, rpk: { x: rpk.x, y: rpk.y }, epk: { x: epk.x, y: epk.y }, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}
function secenekler(args) {
  const s = {}; let son = null;
  for (const a of args) { if (a.startsWith('--')) { son = a.slice(2); s[son] = []; } else if (son) s[son].push(a); else dur('Beklenmeyen değer: ' + a); }
  return s;
}

const [komut, ...gerisi] = process.argv.slice(2);
if (komut === 'veri') {
  const s = secenekler(gerisi);
  for (const k of ['doctors', 'plans', 'config']) if (!s[k] || !s[k].length) dur('--' + k + ' için en az bir dosya verin.');
  const hekimHam = dokumOku(s.doctors), planlar = dokumOku(s.plans), ayarlar = dokumOku(s.config);
  const hekimler = {};
  for (const [id, d] of Object.entries(hekimHam)) if (d && typeof d === 'object' && typeof d.ad === 'string') hekimler[id] = hekimSadelestir(d);
  const n = Object.keys(hekimler).length;
  if (n < 1) dur('Dökümde hekim yok; data.enc değiştirilmedi.');
  if (!ayarlar.main || typeof ayarlar.main !== 'object') dur('config/main bulunamadı; data.enc değiştirilmedi.');
  let yenileme = '';
  try { yenileme = String(JSON.parse(fs.readFileSync(AYAR, 'utf8')).yenileme || ''); } catch (e) { /* ayar dosyası isteğe bağlı */ }
  const at = new Date().toISOString();
  const zarf = await sifrele(JSON.stringify({ v: 1, at, yenileme, doctors: hekimler, plans: planlar, config: { main: ayarlar.main } }));
  const hedef = path.join(KOK, 'data.enc');
  fs.writeFileSync(hedef, JSON.stringify(zarf) + '\n');
  const ziyaret = Object.values(hekimler).reduce((t, d) => t + Object.keys(d.z || {}).length, 0);
  console.log(`data.enc yazıldı: ${n} hekim, ${ziyaret} ziyaret kaydı, ${Object.keys(planlar).length} haftalık plan, ${fs.statSync(hedef).size} bayt, ${at}`);
} else if (komut === 'sayfa') {
  const kaynak = gerisi[0];
  if (!kaynak) dur('Uygulama sayfasının yolunu verin.');
  let html = fs.readFileSync(kaynak, 'utf8');
  if (!html.includes('__HZT_SNAP')) dur('Bu sayfa kopya kipini desteklemiyor (eski sürüm).');
  if (html.includes('<script src="snap.js">')) dur('Bu sayfa zaten kopya için hazırlanmış.');
  const i = html.indexOf('<script>');
  if (i < 0 || html.indexOf('<script>', i + 1) >= 0) dur('Sayfada tam bir tane <script> bekleniyordu.');
  html = html.slice(0, i) + '<script src="snap.js"></script>\n' + html.slice(i);
  html = html.replace(/<meta name="claude:search"[^>]*>\n?/, '');
  if (!html.includes('<title>')) dur('Sayfada <title> yok.');
  const simge = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%2314181a'/%3E%3Cpath d='M9 16.5l4.5 4.5L23 11.5' fill='none' stroke='%23fff' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E";
  html = html.replace('<title>', '<meta name="robots" content="noindex,nofollow">\n<meta name="referrer" content="no-referrer">\n<link rel="icon" href="' + simge + '">\n<title>');
  fs.writeFileSync(path.join(KOK, 'index.html'), html);
  console.log(`index.html yazıldı: ${Buffer.byteLength(html)} bayt`);
} else if (komut === 'anahtar') {
  if (fs.existsSync(ACIK) && !gerisi.includes('--degistir')) dur('Anahtar zaten var. Yenisi üretilirse verilmiş bağlantılar yeni verileri açamaz; gerçekten isteniyorsa --degistir ekleyin.');
  const cift = await subtle.generateKey(EGRI, true, ['deriveBits']);
  const jwk = await subtle.exportKey('jwk', cift.privateKey);
  fs.writeFileSync(ACIK, JSON.stringify({ x: jwk.x, y: jwk.y }) + '\n');
  console.log('Açık anahtar tools/acik-anahtar.json dosyasına yazıldı.');
  console.log('Bağlantı anahtarı (yalnızca bağlantının sonuna eklenir, depoya yazılmaz): ' + jwk.d);
} else {
  dur('Komut: veri | sayfa | anahtar');
}
