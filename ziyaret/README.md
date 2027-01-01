# Hekim ziyaret takibi — salt okunur kopya

Haftalık ziyaret planının, görülen hekimlerin ve özetin yalnızca izlenebilen bir kopyası. Asıl uygulama Claude'da çalışır; bu klasör onun belirli aralıklarla yenilenen kopyasıdır ve buradan hiçbir şey değiştirilemez.

## Veriler şifrelidir

- `data.enc` dosyası şifrelidir (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM). Depoda açık hâlde hiçbir hekim bilgisi yoktur.
- Sayfa yalnızca sonunda erişim anahtarı bulunan bağlantıyla açılır: `…/ziyaret/#k=…`. Anahtar tarayıcıda kalır; sunucuya gönderilmez, depoda da yoktur.
- Bağlantıyı bilen herkes sayfayı görebilir. Bağlantı yanlış birinin eline geçerse anahtar yenilenir (`node tools/yenile.mjs anahtar --degistir`) ve eski bağlantı yeni verileri açamaz.
- Hekimlere ait saha notları ve ziyaret notları kopyaya alınmaz.

## Dosyalar

| Dosya | İşi |
| --- | --- |
| `index.html` | Uygulamanın sayfası (Claude'daki sayfanın kopyası) |
| `snap.js` | Veriyi tarayıcıda çözer ve sayfaya salt okunur olarak verir |
| `data.enc` | Şifreli veri |
| `tools/yenile.mjs` | Kopyayı üreten araç (Node 18+, bağımlılığı yok) |
| `tools/acik-anahtar.json` | Şifrelemede kullanılan açık anahtar (gizli değildir) |
| `tools/ayar.json` | Sayfada görünen yenileme açıklaması |

## Yenileme

Bu klasörün içinden:

```
node tools/yenile.mjs veri --doctors <döküm> --plans <döküm> --config <döküm>   # data.enc
node tools/yenile.mjs sayfa <uygulamanın index.html dosyası>                      # index.html
```

Dökümler uygulamanın veritabanından alınır ve depoya konmaz; klasördeki `.gitignore` yalnızca yukarıdaki dosyalara izin verir.
