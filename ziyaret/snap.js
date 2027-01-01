/* Hekim ziyaret takibi — salt okunur kopya.
   Veriler data.enc dosyasında şifreli durur ve yalnızca bağlantının sonundaki anahtarla (#k=…),
   bu tarayıcının içinde açılır. Anahtar hiçbir sunucuya gönderilmez; depoda da yoktur. */
(function () {
  'use strict';
  var SNAP = window.__HZT_SNAP = { at: null, yenileme: '', err: null };
  var LS = 'hzt-snap-k', BICIM = /^[A-Za-z0-9_-]{43}$/;
  var m = /(?:^#|&)k=([A-Za-z0-9_-]{43})(?:&|$)/.exec(location.hash || '');
  var baglantidan = !!m, k = m ? m[1] : null;
  if (!k) { try { k = localStorage.getItem(LS); } catch (e) { k = null; } if (k && !BICIM.test(k)) k = null; }

  function b64(s) {
    var bin = atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  async function ac() {
    if (!k) { SNAP.err = 'anahtar-yok'; return null; }
    var zarf;
    try {
      if (!(window.crypto && crypto.subtle)) throw new Error('kripto yok');
      var r = await fetch('data.enc', { cache: 'no-cache' });
      if (!r.ok) throw new Error('http ' + r.status);
      zarf = await r.json();
    } catch (e) { SNAP.err = 'veri-yok'; return null; }
    var veri;
    try {
      var egri = { name: 'ECDH', namedCurve: 'P-256' };
      var ozel = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: zarf.rpk.x, y: zarf.rpk.y, d: k, ext: true }, egri, false, ['deriveBits']);
      var gecici = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: zarf.epk.x, y: zarf.epk.y, ext: true }, egri, false, []);
      var ortak = await crypto.subtle.deriveBits({ name: 'ECDH', public: gecici }, ozel, 256);
      var hk = await crypto.subtle.importKey('raw', ortak, 'HKDF', false, ['deriveKey']);
      var aes = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: b64(zarf.salt), info: new TextEncoder().encode('hzt-snap-v1') },
        hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      var duz = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(zarf.iv) }, aes, b64(zarf.ct));
      veri = JSON.parse(new TextDecoder().decode(duz));
    } catch (e) {
      SNAP.err = 'anahtar-yanlis';
      if (!baglantidan) { try { localStorage.removeItem(LS); } catch (e2) { /* önemsiz */ } }
      return null;
    }
    try { localStorage.setItem(LS, k); } catch (e) { /* önemsiz */ }   // aynı cihazda kısa adresle de açılsın
    SNAP.at = typeof veri.at === 'string' ? veri.at : null;
    SNAP.yenileme = typeof veri.yenileme === 'string' ? veri.yenileme : '';
    return veri;
  }

  /* Uygulamanın beklediği veritabanı arayüzünün salt okunur, bellek içi karşılığı. */
  function dbKur(veri) {
    var meta = { fromCache: false, hasPendingWrites: false };
    var kopya = function (x) { return JSON.parse(JSON.stringify(x)); };
    var yazilamaz = function () { return Promise.reject({ code: 'invalid_argument', message: 'salt okunur kopya' }); };
    function belge(yol) {
      var p = yol.split('/'), kol = veri[p[0]] || {}, d = Object.prototype.hasOwnProperty.call(kol, p[1]) ? kol[p[1]] : undefined;
      return { id: p[1], exists: d !== undefined, data: function () { return d === undefined ? undefined : kopya(d); }, metadata: meta };
    }
    function koleksiyon(ad) {
      var kol = veri[ad] || {}, docs = Object.keys(kol).sort().map(function (id) { return belge(ad + '/' + id); });
      return { docs: docs, size: docs.length, empty: !docs.length, docChanges: function () { return []; }, metadata: meta };
    }
    function docRef(yol) {
      return { id: yol.split('/').pop(), path: yol, get: function () { return Promise.resolve(belge(yol)); }, set: yazilamaz, update: yazilamaz, delete: yazilamaz,
        onSnapshot: function (cb) { var t = setTimeout(function () { cb(belge(yol)); }, 0); return function () { clearTimeout(t); }; } };
    }
    function colRef(ad) {
      var q = { path: ad, where: function () { return q; }, orderBy: function () { return q; }, limit: function () { return q; },
        get: function () { return Promise.resolve(koleksiyon(ad)); }, add: yazilamaz, doc: function (id) { return docRef(ad + '/' + id); },
        onSnapshot: function (cb) { var t = setTimeout(function () { cb(koleksiyon(ad)); }, 0); return function () { clearTimeout(t); }; } };
      return q;
    }
    return { doc: docRef, collection: colRef };
  }

  var hazir = ac();
  var izleyici = { canEdit: function () { return Promise.resolve(false); }, isOwner: function () { return Promise.resolve(false); } };
  window.claude = { use: function (ad) {
    return hazir.then(function (veri) { return ad === 'db' ? (veri ? dbKur(veri) : null) : ad === 'user' ? izleyici : null; });
  } };
})();
